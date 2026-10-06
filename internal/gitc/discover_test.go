package gitc_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/samiol29/vector/internal/gitc"
)

func TestDiscoveryNormalAndNested(t *testing.T) {
	d := newRepo(t)
	write(t, d, "deep/er/file.txt", "x")
	e := newEnv(t, realRunner())
	for _, cwd := range []string{d, filepath.Join(d, "deep"), filepath.Join(d, "deep/er")} {
		rp, ok := e.c.Resolve(bg, cwd)
		if !ok || rp.Repo == nil || rp.Path != d || rp.Repo.RootPath != d || rp.Name != filepath.Base(d) {
			t.Fatalf("%s → %+v", cwd, rp)
		}
		if rp.Repo.GitCommonDir == nil || *rp.Repo.GitCommonDir != filepath.Join(d, ".git") {
			t.Fatalf("common dir %v", rp.Repo.GitCommonDir)
		}
	}
	// a nested working directory belongs to the repository root's project, not to a project of its own
	a, _ := e.c.Resolve(bg, filepath.Join(d, "deep"))
	b, _ := e.c.Resolve(bg, d)
	if a.Path != b.Path {
		t.Fatal("projects must be keyed by repository root")
	}
}

func TestDiscoveryIsCached(t *testing.T) {
	d := newRepo(t)
	r := realRunner()
	e := newEnv(t, r)
	for i := 0; i < 5; i++ {
		e.c.Resolve(bg, d)
	}
	if n := r.count("git", "--show-toplevel"); n != 1 {
		t.Fatalf("rev-parse ran %d times for one cwd", n)
	}
}

func TestNonRepositoryIsAPlainProject(t *testing.T) {
	d := realDir(t)
	e := newEnv(t, realRunner())
	rp, ok := e.c.Resolve(bg, d)
	if !ok || rp.Repo != nil || rp.Path != d {
		t.Fatalf("%+v", rp)
	}
	// it is rechecked after the negative TTL (git init in the meantime)
	git(t, d, "init", "-q")
	if rp, _ := e.c.Resolve(bg, d); rp.Repo != nil {
		t.Fatal("negative result must be cached for a while")
	}
	e.clk.Advance(61e9)
	if rp, _ := e.c.Resolve(bg, d); rp.Repo == nil {
		t.Fatal("a directory that became a repository must be rediscovered")
	}
}

func TestMissingAndInvalidDirectories(t *testing.T) {
	e := newEnv(t, realRunner())
	d := realDir(t)
	gone := filepath.Join(d, "gone")
	if rp, ok := e.c.Resolve(bg, gone); !ok || rp.Repo != nil || rp.Path != gone {
		t.Fatalf("a missing cwd is still a (plain) project: %+v", rp)
	}
	for _, bad := range []string{"", "relative/path", "-C", "--upload-pack=x", "/a/../b", "/a//b", "/trailing/", "/nul\x00byte"} {
		if _, ok := e.c.Resolve(bg, bad); ok {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestRepositoryRemovedAfterDiscovery(t *testing.T) {
	d := newRepo(t)
	e := newEnv(t, realRunner())
	repo, _ := e.register(d)
	if g := e.collect(repo.ID); g.Error != nil {
		t.Fatal(*g.Error)
	}
	good := e.state(repo.ID)
	if err := os.RemoveAll(d); err != nil {
		t.Fatal(err)
	}
	g := e.collect(repo.ID)
	if g.Error == nil || *g.Error != "git: repository path is missing or not a directory" {
		t.Fatalf("a vanished repository is an explicit error, never 'clean': %+v", g.Error)
	}
	if g.CollectedAt != good.CollectedAt || g.HeadOID == nil || *g.HeadOID != *good.HeadOID {
		t.Fatal("the last good state and its timestamp must stay visible beside the error")
	}
	if rp, ok := e.c.Resolve(bg, d); !ok || rp.Repo != nil {
		t.Fatalf("the cached repository is gone: %+v", rp)
	}
	// it reappears
	if err := os.MkdirAll(d, 0o755); err != nil {
		t.Fatal(err)
	}
	git(t, d, "init", "-q")
	write(t, d, "n", "n")
	e.clk.Advance(1e9)
	g = e.collect(repo.ID)
	if g.Error != nil || g.Untracked != 1 {
		t.Fatalf("recovery: %+v", g)
	}
}

func TestMultipleRepositories(t *testing.T) {
	a, b := newRepo(t), newRepo(t)
	write(t, b, "only-in-b", "x")
	e := newEnv(t, realRunner())
	ra, _ := e.register(a)
	rb, _ := e.register(b)
	if ra.ID == rb.ID || ra.RootPath == rb.RootPath {
		t.Fatal("distinct repositories")
	}
	if ga, gb := e.collect(ra.ID), e.collect(rb.ID); ga.Untracked != 0 || gb.Untracked != 1 {
		t.Fatalf("state leaked between repositories: %d %d", ga.Untracked, gb.Untracked)
	}
}

func TestWorktreesAreSeparateRootsSharingACommonDir(t *testing.T) {
	d := newRepo(t)
	wt := filepath.Join(realDir(t), "wt")
	git(t, d, "worktree", "add", "-q", "-b", "wt-branch", wt)
	e := newEnv(t, realRunner())
	main, _ := e.register(d)
	other, _ := e.register(wt)
	if main.RootPath == other.RootPath || main.GitCommonDir == nil || other.GitCommonDir == nil || *main.GitCommonDir != *other.GitCommonDir {
		t.Fatalf("main=%v/%v worktree=%v/%v", main.RootPath, main.GitCommonDir, other.RootPath, other.GitCommonDir)
	}
	write(t, wt, "wt-only", "x")
	if g := e.collect(other.ID); g.Branch == nil || *g.Branch != "wt-branch" || g.Untracked != 1 {
		t.Fatalf("%+v", g)
	}
	if g := e.collect(main.ID); g.Untracked != 0 || *g.Branch != "main" {
		t.Fatalf("worktree state leaked into the main checkout: %+v", g)
	}
	// operation detection reads the worktree's own git dir (.git is a file there)
	git(t, wt, "checkout", "-q", "main~0", "--detach")
	write(t, wt, "a.txt", "wt\n")
	git(t, wt, "commit", "-q", "-am", "wt change")
	git(t, d, "checkout", "-q", "-b", "other")
	write(t, d, "a.txt", "main\n")
	git(t, d, "commit", "-q", "-am", "main change")
	_ = tryGit(wt, "cherry-pick", "other")
	if g := e.collect(other.ID); g.Operation == nil || *g.Operation != "cherry-pick" {
		t.Fatalf("worktree operation: %s", str(g.Operation))
	}
	if g := e.collect(main.ID); g.Operation != nil {
		t.Fatalf("operation leaked to the main checkout: %s", str(g.Operation))
	}
}

func TestConfiguredNamesAndAllowedRoots(t *testing.T) {
	d := newRepo(t)
	inside := realDir(t)
	git(t, inside, "init", "-q")
	e := newEnv(t, realRunner(), func(c *gitc.Config) {
		c.ProjectNames = map[string]string{d: "MIL"}
		c.AllowedRoots = []string{d, filepath.Join(d, "..", "nope")}
	})
	rp, ok := e.c.Resolve(bg, d)
	if !ok || rp.Name != "MIL" || rp.Repo == nil {
		t.Fatalf("%+v", rp)
	}
	// outside the allowed roots: no git is run, the directory is a plain project
	r := realRunner()
	e2 := newEnv(t, r, func(c *gitc.Config) { c.AllowedRoots = []string{d} })
	rp, ok = e2.c.Resolve(bg, inside)
	if !ok || rp.Repo != nil || rp.Path != inside || len(r.recorded()) != 0 {
		t.Fatalf("%+v ops=%v", rp, r.recorded())
	}
	// a prefix that is not a path boundary is outside too
	sib := d + "-sibling"
	_ = os.MkdirAll(sib, 0o755)
	t.Cleanup(func() { _ = os.RemoveAll(sib) })
	if rp, _ := e2.c.Resolve(bg, sib); rp.Repo != nil {
		t.Fatal("/x-sibling is not under /x")
	}
}

func TestAssociationSurvivesRestart(t *testing.T) {
	d := newRepo(t)
	e := newEnv(t, realRunner())
	repo, proj := e.register(d)
	e.collect(repo.ID)
	// a fresh collector (daemon restart) resolves to the same stored identities
	c2 := gitc.New(gitc.Config{Store: e.st, Runner: realRunner(), Clock: e.clk})
	defer c2.Close()
	rp, _ := c2.Resolve(bg, filepath.Join(d, "."))
	if rp.Repo == nil || rp.Repo.RootPath != repo.RootPath {
		t.Fatalf("%+v", rp)
	}
	if err := c2.CollectNow(bg, repo.ID); err != nil {
		t.Fatal(err)
	}
	if g := e.state(repo.ID); g.Error != nil {
		t.Fatal(*g.Error)
	}
	_ = proj
}
