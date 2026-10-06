package gitc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/samiol29/vector/internal/contract"
	"github.com/samiol29/vector/internal/store"
)

// The optional pull-request collector (§12.1). It runs only for repositories of a project with pr_tracking = 1 that has
// a live session, at most every 5 minutes, after `gh auth status` succeeded, and only the two fixed gh operations
// exist. Whatever goes wrong becomes text in git_states.error and a nil pr; local Git state is never affected.

func (c *Collector) hostAllowed(h string) bool {
	for _, a := range c.cfg.GitHubHosts {
		if strings.EqualFold(a, h) {
			return true
		}
	}
	return false
}

// prWanted reports whether pr_tracking is on for a project of the repository that has a live session.
func (c *Collector) prWanted(ctx context.Context, repoID string) (tracking, live bool) {
	q := c.cfg.Store.Read()
	projs, err := store.Projects.List(ctx, q)
	if err != nil {
		return false, false
	}
	for _, p := range projs {
		if p.RepositoryID == nil || *p.RepositoryID != repoID || !p.PRTracking {
			continue
		}
		tracking = true
		ss, err := store.Sessions.List(ctx, q, store.SessionFilter{ProjectID: p.ID, Limit: 200})
		if err != nil {
			continue
		}
		for _, s := range ss {
			if s.Status != contract.SessionStatusEnded {
				return true, true
			}
		}
	}
	return tracking, false
}

func (c *Collector) collectPR(ctx context.Context, repo store.Repository) {
	tracking, live := c.prWanted(ctx, repo.ID)
	if !tracking {
		c.clearPR(ctx, repo.ID)
		return
	}
	if !live {
		return
	}
	now := c.cfg.Clock.Now()
	c.mu.Lock()
	rs := c.stateLocked(repo.ID)
	if !rs.lastPR.IsZero() && now.Sub(rs.lastPR) < PRInterval {
		c.mu.Unlock()
		return // a failure is never retried faster than the normal interval
	}
	rs.lastPR = now
	c.mu.Unlock()

	pr, errMsg := c.fetchPR(ctx, repo)
	if ctx.Err() != nil {
		return
	}
	c.mu.Lock()
	rs.ghErr = errMsg
	c.mu.Unlock()
	var js *string
	if pr != nil {
		b, _ := json.Marshal(pr)
		s := string(b)
		js = &s
	}
	var em *string
	if errMsg != "" {
		em = &errMsg
	}
	if err := c.cfg.Store.Write(ctx, func(ctx context.Context, tx txT) error {
		if err := store.GitStates.SetPR(ctx, tx, repo.ID, js); err != nil {
			return err
		}
		return store.GitStates.SetErrorOnly(ctx, tx, repo.ID, em)
	}); err != nil && ctx.Err() == nil {
		c.log.Warn("gitc: record pr", "repo", repo.ID, "err", err)
	}
}

func (c *Collector) clearPR(ctx context.Context, repoID string) {
	c.mu.Lock()
	had := false
	if rs := c.repos[repoID]; rs != nil {
		had = rs.ghErr != "" || !rs.lastPR.IsZero()
		rs.ghErr, rs.lastPR = "", time.Time{}
	}
	c.mu.Unlock()
	if g, err := store.GitStates.ByRepository(ctx, c.cfg.Store.Read(), repoID); err == nil && (g.PR != nil || had) {
		_ = c.cfg.Store.Write(ctx, func(ctx context.Context, tx txT) error {
			if err := store.GitStates.SetPR(ctx, tx, repoID, nil); err != nil {
				return err
			}
			return store.GitStates.SetErrorOnly(ctx, tx, repoID, nil)
		})
	}
}

func (c *Collector) fetchPR(ctx context.Context, repo store.Repository) (*contract.PullRequest, string) {
	host := ""
	if repo.RemoteURLRedacted != nil {
		_, host, _ = RedactRemote(*repo.RemoteURLRedacted)
	}
	if host == "" || !c.hostAllowed(host) {
		return nil, "gh: repository has no GitHub remote"
	}
	if _, err := c.cfg.Runner.Run(ctx, opGHAuth(repo.RootPath)); err != nil {
		var ee *ExitError
		if errors.As(err, &ee) {
			return nil, "gh: not authenticated (run gh auth login)"
		}
		return nil, describe("gh", err)
	}
	out, err := c.cfg.Runner.Run(ctx, opGHPR(repo.RootPath, host))
	if err != nil {
		var ee *ExitError
		if errors.As(err, &ee) {
			low := strings.ToLower(ee.Stderr)
			switch {
			case strings.Contains(low, "no pull requests found"):
				return nil, "" // not an error: the branch simply has no pull request
			case strings.Contains(low, "rate limit"):
				return nil, "gh: GitHub rate limit reached"
			case strings.Contains(low, "could not resolve to a repository") || strings.Contains(low, "not found"):
				return nil, "gh: repository not accessible"
			case strings.Contains(low, "could not resolve") || strings.Contains(low, "dial tcp") || strings.Contains(low, "timeout") || strings.Contains(low, "connection"):
				return nil, "gh: GitHub is unreachable"
			}
		}
		return nil, describe("gh", err)
	}
	pr, err := ParsePR(out)
	if err != nil {
		return nil, "gh: malformed output"
	}
	return pr, ""
}

type ghPR struct {
	Number         *int              `json:"number"`
	State          string            `json:"state"`
	ReviewDecision string            `json:"reviewDecision"`
	Rollup         []json.RawMessage `json:"statusCheckRollup"`
}

type ghCheck struct {
	Status     string `json:"status"`     // CheckRun: QUEUED | IN_PROGRESS | COMPLETED
	Conclusion string `json:"conclusion"` // CheckRun: SUCCESS | FAILURE | ...
	State      string `json:"state"`      // StatusContext: SUCCESS | FAILURE | ERROR | PENDING
}

// ParsePR turns `gh pr view --json number,state,reviewDecision,statusCheckRollup` into the contract's PullRequest.
// Only those four facts survive: no titles, URLs, authors or check names.
func ParsePR(out []byte) (*contract.PullRequest, error) {
	var g ghPR
	dec := json.NewDecoder(bytes.NewReader(out))
	if err := dec.Decode(&g); err != nil || g.Number == nil || *g.Number <= 0 || g.State == "" {
		return nil, errMalformed
	}
	pr := &contract.PullRequest{Number: *g.Number, State: strings.ToLower(cleanText(g.State, 32))}
	if g.ReviewDecision != "" {
		r := strings.ToLower(cleanText(g.ReviewDecision, 32))
		pr.Review = &r
	}
	failing, pending, any := false, false, false
	for _, raw := range g.Rollup {
		var ck ghCheck
		if json.Unmarshal(raw, &ck) != nil {
			return nil, errMalformed
		}
		any = true
		switch strings.ToUpper(ck.Conclusion + ck.State) {
		case "FAILURE", "ERROR", "TIMED_OUT", "CANCELLED", "STARTUP_FAILURE", "ACTION_REQUIRED":
			failing = true
		case "SUCCESS", "NEUTRAL", "SKIPPED":
		default:
			pending = true
		}
		if s := strings.ToUpper(ck.Status); s != "" && s != "COMPLETED" {
			pending = true
		}
	}
	if any {
		v := "passing"
		switch {
		case failing:
			v = "failing"
		case pending:
			v = "pending"
		}
		pr.Checks = &v
	}
	return pr, nil
}
