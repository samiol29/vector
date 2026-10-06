package gitc

import (
	"context"
	"path/filepath"
	"strings"
	"time"

	"github.com/samiol29/vector/internal/sessions"
	"github.com/samiol29/vector/internal/store"
)

type cacheEntry struct {
	res  sessions.ResolvedProject
	repo bool      // a git repository (false: plain directory project)
	at   time.Time // for negative entries
}

// validCwd accepts only clean absolute paths: nothing that starts with "-", nothing relative, nothing with NUL or "..".
func validCwd(cwd string) bool {
	return cwd != "" && len(cwd) <= 4096 && filepath.IsAbs(cwd) && filepath.Clean(cwd) == cwd && !strings.ContainsRune(cwd, 0)
}

func (c *Collector) allowed(cwd string) bool {
	if len(c.cfg.AllowedRoots) == 0 {
		return true
	}
	for _, r := range c.cfg.AllowedRoots {
		r = filepath.Clean(r)
		if cwd == r || strings.HasPrefix(cwd, strings.TrimSuffix(r, "/")+"/") {
			return true
		}
	}
	return false
}

// Resolve maps a working directory to its project (ingest.ProjectResolver, §8 and §12.1). A directory inside a git
// repository belongs to the project rooted at the repository's top level (worktrees are separate roots that share a
// git_common_dir); any other directory is a project of its own. The answer is cached per cwd; a cached repository
// whose root has since disappeared is rediscovered, and a non-repository is rechecked after a minute. Git being
// missing or failing never fails resolution: the directory simply becomes a plain project.
func (c *Collector) Resolve(ctx context.Context, cwd string) (sessions.ResolvedProject, bool) {
	if !validCwd(cwd) {
		return sessions.ResolvedProject{}, false
	}
	plain := sessions.ResolvedProject{Path: cwd, Name: c.name(cwd)}
	if !c.allowed(cwd) {
		return plain, true
	}
	now := c.cfg.Clock.Now()
	c.mu.Lock()
	e, hit := c.cache[cwd]
	c.mu.Unlock()
	if hit {
		switch {
		case e.repo && c.cfg.FS.IsDir(e.res.Path):
			return e.res, true
		case !e.repo && now.Sub(e.at) < negativeCacheTTL:
			return plain, true
		}
	}
	res, isRepo := c.discover(ctx, cwd, now)
	c.mu.Lock()
	if len(c.cache) >= maxCache {
		for k := range c.cache { // bounded: drop an arbitrary half
			delete(c.cache, k)
			if len(c.cache) <= maxCache/2 {
				break
			}
		}
	}
	c.cache[cwd] = cacheEntry{res: res, repo: isRepo, at: now}
	c.mu.Unlock()
	return res, true
}

func (c *Collector) name(root string) string {
	c.mu.Lock()
	n := c.names[root]
	c.mu.Unlock()
	if n != "" {
		return n
	}
	return filepath.Base(root)
}

// SetProjectNames replaces the configured display names (config reload) and forgets cached resolutions so the next
// session event picks the new name up.
func (c *Collector) SetProjectNames(names map[string]string) {
	c.mu.Lock()
	c.names = names
	c.cache = map[string]cacheEntry{}
	c.mu.Unlock()
}

func (c *Collector) discover(ctx context.Context, cwd string, now time.Time) (sessions.ResolvedProject, bool) {
	plain := sessions.ResolvedProject{Path: cwd, Name: c.name(cwd)}
	if !c.cfg.FS.IsDir(cwd) {
		return plain, false
	}
	out, err := c.cfg.Runner.Run(ctx, opDiscover(cwd))
	if err != nil {
		if ctx.Err() == nil {
			c.log.Debug("gitc: not a repository", "cwd", cwd, "err", describe("git", err))
		}
		return plain, false
	}
	lines := strings.Split(strings.TrimRight(string(out), "\n"), "\n")
	if len(lines) != 3 || !filepath.IsAbs(lines[0]) {
		c.log.Warn("gitc: unexpected rev-parse output", "cwd", cwd)
		return plain, false
	}
	root, common := filepath.Clean(lines[0]), lines[1]
	if !filepath.IsAbs(common) {
		common = filepath.Join(cwd, common)
	}
	repo := store.Repository{RootPath: root, GitCommonDir: &common, FirstSeenAt: now.UnixMilli(), LastSeenAt: now.UnixMilli()}
	if o, err := c.cfg.Runner.Run(ctx, opRemote(root)); err == nil {
		if red, _, ok := RedactRemote(string(o)); ok {
			repo.RemoteURLRedacted = &red
		}
	}
	if o, err := c.cfg.Runner.Run(ctx, opDefaultBranch(root)); err == nil {
		if b := strings.TrimPrefix(strings.TrimSpace(string(o)), "origin/"); b != "" && len(b) < 256 {
			repo.DefaultBranch = &b
		}
	}
	return sessions.ResolvedProject{Path: root, Name: c.name(root), Repo: &repo}, true
}
