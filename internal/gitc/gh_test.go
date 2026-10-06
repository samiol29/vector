package gitc_test

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/samiol29/vector/internal/contract"
	"github.com/samiol29/vector/internal/gitc"
	"github.com/samiol29/vector/internal/store"
)

// fakeGH answers gh from scripted values and git from fakeGit.
type fakeGH struct {
	*fakeGit
	mu       sync.Mutex
	authErr  error
	prOut    []byte
	prErr    error
	authRuns int
	prRuns   int
	envs     [][]string
}

func (f *fakeGH) Run(ctx context.Context, op gitc.Op) ([]byte, error) {
	if op.Bin() != "gh" {
		return f.fakeGit.Run(ctx, op)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	a := strings.Join(op.Args(), " ")
	switch {
	case a == "auth status":
		f.authRuns++
		return nil, f.authErr
	case strings.HasPrefix(a, "pr view "):
		f.prRuns++
		f.envs = append(f.envs, op.Env())
		return f.prOut, f.prErr
	}
	return nil, errors.New("unexpected gh operation " + a)
}

func (f *fakeGH) set(out string, err error) {
	f.mu.Lock()
	f.prOut, f.prErr = []byte(out), err
	f.mu.Unlock()
}
func (f *fakeGH) runs() (int, int) { f.mu.Lock(); defer f.mu.Unlock(); return f.authRuns, f.prRuns }

const prJSON = `{"number":42,"state":"OPEN","reviewDecision":"APPROVED","statusCheckRollup":[{"status":"COMPLETED","conclusion":"SUCCESS","name":"build"},{"state":"SUCCESS","context":"ci"}],"title":"secret title","url":"https://x"}`

type ghEnv struct {
	*env
	gh   *fakeGH
	root string
	id   string
	proj store.Project
}

func newGH(t *testing.T, remote string, mod ...func(*gitc.Config)) *ghEnv {
	t.Helper()
	gh := &fakeGH{fakeGit: newFakeGit()}
	gh.set(prJSON, nil)
	e := newEnv(t, gh, mod...)
	root := realDir(t)
	id, proj := e.registerRaw(root)
	if remote != "" {
		if err := e.st.WriteNow(bg, func(ctx context.Context, tx txT) error {
			_, err := store.Repositories.Upsert(ctx, tx, store.Repository{ID: id, RootPath: root, RemoteURLRedacted: &remote, FirstSeenAt: 1, LastSeenAt: 1})
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	e.session("S", contract.SessionStatusWorking, proj.ID)
	e.setPRTracking(proj.ID, true)
	return &ghEnv{env: e, gh: gh, root: root, id: id, proj: proj}
}

func (g *ghEnv) pr(t *testing.T) *contract.PullRequest {
	t.Helper()
	st := g.state(g.id)
	if st.PR == nil {
		return nil
	}
	var p contract.PullRequest
	if err := jsonUnmarshal(*st.PR, &p); err != nil {
		t.Fatal(err)
	}
	return &p
}

func TestPullRequestCollected(t *testing.T) {
	g := newGH(t, "git@github.com:owner/repo.git")
	g.collect(g.id)
	p := g.pr(t)
	if p == nil || p.Number != 42 || p.State != "open" || p.Review == nil || *p.Review != "approved" || p.Checks == nil || *p.Checks != "passing" {
		t.Fatalf("%+v", p)
	}
	if st := g.state(g.id); st.Error != nil {
		t.Fatal(*st.Error)
	}
	if strings.Contains(*g.state(g.id).PR, "secret title") || strings.Contains(*g.state(g.id).PR, "https") {
		t.Fatal("only number/state/review/checks may be stored")
	}
}

func TestPullRequestIsOptionalAndLocalStateAlwaysWorks(t *testing.T) {
	cases := []struct {
		name    string
		authErr error
		prErr   error
		prOut   string
		want    string
	}{
		{"gh not installed", gitc.ErrNotInstalled, nil, "", "gh is not installed"},
		{"not authenticated", &gitc.ExitError{Code: 1, Stderr: "You are not logged into any GitHub hosts"}, nil, "", "gh: not authenticated (run gh auth login)"},
		{"offline", nil, &gitc.ExitError{Code: 1, Stderr: "error connecting to api.github.com\ndial tcp: lookup api.github.com: no such host"}, "", "gh: GitHub is unreachable"},
		{"timeout", nil, gitc.ErrTimeout, "", "gh timed out"},
		{"rate limit", nil, &gitc.ExitError{Code: 1, Stderr: "GraphQL: API rate limit exceeded"}, "", "gh: GitHub rate limit reached"},
		{"private repo", nil, &gitc.ExitError{Code: 1, Stderr: "GraphQL: Could not resolve to a Repository with the name 'x/y'."}, "", "gh: repository not accessible"},
		{"malformed json", nil, nil, "{not json", "gh: malformed output"},
		{"missing number", nil, nil, `{"state":"OPEN"}`, "gh: malformed output"},
		{"bad rollup", nil, nil, `{"number":1,"state":"OPEN","statusCheckRollup":[7]}`, "gh: malformed output"},
		{"unexpected failure", nil, &gitc.ExitError{Code: 4, Stderr: "boom"}, "", "gh: boom"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			g := newGH(t, "https://github.com/o/r")
			g.gh.authErr = c.authErr
			g.gh.set(c.prOut, c.prErr)
			st := g.collect(g.id)
			if st.Error == nil || *st.Error != c.want {
				t.Fatalf("error %q, want %q", str(st.Error), c.want)
			}
			if st.PR != nil {
				t.Fatalf("no PR may be claimed: %s", *st.PR)
			}
			if st.HeadOID == nil || st.Branch == nil {
				t.Fatal("local git state must be complete despite the gh failure")
			}
			// the failure survives the next local collection (they share the error column) until gh recovers
			g.clk.Advance(time.Second)
			if st := g.collect(g.id); st.Error == nil || *st.Error != c.want {
				t.Fatalf("a local collection wiped the gh error: %q", str(st.Error))
			}
		})
	}
}

func TestNoPullRequestForBranchIsNotAnError(t *testing.T) {
	g := newGH(t, "https://github.com/o/r")
	g.gh.set("", &gitc.ExitError{Code: 1, Stderr: `no pull requests found for branch "main"`})
	st := g.collect(g.id)
	if st.Error != nil || st.PR != nil {
		t.Fatalf("%+v", st)
	}
}

func TestNonGitHubRemotes(t *testing.T) {
	for _, remote := range []string{"", "https://gitlab.com/o/r", "git@bitbucket.org:o/r.git", "/srv/git/r.git", "https://github.com.evil.example/o/r"} {
		g := newGH(t, remote)
		st := g.collect(g.id)
		if st.Error == nil || *st.Error != "gh: repository has no GitHub remote" || st.PR != nil {
			t.Errorf("%q: %q", remote, str(st.Error))
		}
		if a, p := g.gh.runs(); a != 0 || p != 0 {
			t.Errorf("%q: gh was invoked for a non-GitHub remote", remote)
		}
	}
}

func TestGitHubEnterpriseOnlyWhenConfigured(t *testing.T) {
	g := newGH(t, "https://ghe.corp.example/o/r", func(c *gitc.Config) { c.GitHubHosts = []string{"github.com", "ghe.corp.example"} })
	st := g.collect(g.id)
	if st.Error != nil || g.pr(t) == nil {
		t.Fatalf("%v", str(st.Error))
	}
	if len(g.gh.envs) != 1 || len(g.gh.envs[0]) != 1 || g.gh.envs[0][0] != "GH_HOST=ghe.corp.example" {
		t.Fatalf("env %v", g.gh.envs)
	}
	plain := newGH(t, "https://ghe.corp.example/o/r")
	if st := plain.collect(plain.id); st.Error == nil {
		t.Fatal("an unconfigured host must not be queried")
	}
}

func TestPullRequestOnlyWhenTrackedAndLive(t *testing.T) {
	g := newGH(t, "https://github.com/o/r")
	g.setPRTracking(g.proj.ID, false)
	g.collect(g.id)
	if a, p := g.gh.runs(); a != 0 || p != 0 {
		t.Fatal("pr_tracking = 0 must never invoke gh")
	}
	g.setPRTracking(g.proj.ID, true)
	if err := g.st.WriteNow(bg, func(ctx context.Context, tx txT) error {
		_, err := tx.ExecContext(ctx, `UPDATE sessions SET status='ended', ended_at=1`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	g.collect(g.id)
	if a, p := g.gh.runs(); a != 0 || p != 0 {
		t.Fatal("no live session: no gh")
	}
}

func TestPullRequestInterval(t *testing.T) {
	g := newGH(t, "https://github.com/o/r")
	g.collect(g.id)
	g.clk.Advance(4 * time.Minute)
	g.collect(g.id)
	if _, p := g.gh.runs(); p != 1 {
		t.Fatalf("gh polled %d times inside 5 minutes", p)
	}
	g.clk.Advance(61 * time.Second)
	g.collect(g.id)
	if _, p := g.gh.runs(); p != 2 {
		t.Fatalf("%d", p)
	}
	// a failure is retried no faster than the normal interval
	g.gh.set("", &gitc.ExitError{Code: 1, Stderr: "rate limit"})
	g.clk.Advance(5 * time.Minute)
	g.collect(g.id)
	g.gh.set(prJSON, nil)
	g.clk.Advance(time.Minute)
	g.collect(g.id)
	if _, p := g.gh.runs(); p != 3 {
		t.Fatalf("a failed poll was retried early: %d", p)
	}
	g.clk.Advance(5 * time.Minute)
	st := g.collect(g.id)
	if st.Error != nil || g.pr(t) == nil {
		t.Fatalf("recovery: %v", str(st.Error))
	}
}

func TestDisablingTrackingClearsTheStoredPR(t *testing.T) {
	g := newGH(t, "https://github.com/o/r")
	g.collect(g.id)
	if g.pr(t) == nil {
		t.Fatal("setup")
	}
	g.setPRTracking(g.proj.ID, false)
	g.clk.Advance(time.Second)
	if g.collect(g.id); g.pr(t) != nil {
		t.Fatal("stale PR kept after tracking was turned off")
	}
}

func TestParsePRChecksSummary(t *testing.T) {
	mk := func(rollup string) string {
		return `{"number":1,"state":"MERGED","reviewDecision":"","statusCheckRollup":` + rollup + `}`
	}
	cases := map[string]string{
		`[]`: "", `[{"status":"COMPLETED","conclusion":"SUCCESS"}]`: "passing", `[{"status":"COMPLETED","conclusion":"SKIPPED"},{"status":"COMPLETED","conclusion":"NEUTRAL"}]`: "passing",
		`[{"status":"COMPLETED","conclusion":"FAILURE"},{"status":"IN_PROGRESS"}]`: "failing", `[{"status":"IN_PROGRESS"}]`: "pending", `[{"status":"QUEUED"}]`: "pending",
		`[{"state":"PENDING"}]`: "pending", `[{"state":"ERROR"}]`: "failing", `[{"status":"COMPLETED","conclusion":"TIMED_OUT"}]`: "failing",
	}
	for roll, want := range cases {
		p, err := gitc.ParsePR([]byte(mk(roll)))
		if err != nil {
			t.Fatalf("%s: %v", roll, err)
		}
		got := ""
		if p.Checks != nil {
			got = *p.Checks
		}
		if got != want || p.State != "merged" || p.Review != nil {
			t.Errorf("%s: checks=%q state=%s review=%v", roll, got, p.State, p.Review)
		}
	}
	for _, bad := range []string{"", "null", "[]", `{"number":0,"state":"OPEN"}`, `{"number":-1,"state":"OPEN"}`, `{"number":1}`, `{"number":"1","state":"OPEN"}`} {
		if _, err := gitc.ParsePR([]byte(bad)); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// the real gh binary, when present, is only asked for its fixed operations and a missing login is an error string
func TestRealGHUnauthenticatedDegradesGracefully(t *testing.T) {
	if _, err := exec.LookPath("gh"); err != nil {
		t.Skip("no gh")
	}
	d := newRepo(t)
	git(t, d, "remote", "add", "origin", "https://github.com/o/r.git")
	home := realDir(t) // an empty HOME: no gh login, no network needed
	t.Setenv("HOME", home)
	t.Setenv("GH_CONFIG_DIR", filepath.Join(home, "gh"))
	t.Setenv("GH_TOKEN", "")
	t.Setenv("GITHUB_TOKEN", "")
	_ = os.Unsetenv("GH_TOKEN")
	e := newEnv(t, realRunner())
	repo, proj := e.register(d)
	e.session("S", contract.SessionStatusWorking, proj.ID)
	e.setPRTracking(proj.ID, true)
	g := e.collect(repo.ID)
	if g.Error == nil || !strings.HasPrefix(*g.Error, "gh") || g.PR != nil || g.HeadOID == nil {
		t.Fatalf("%v", str(g.Error))
	}
}
