package gitc

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/samiol29/vector/internal/contract"
	"github.com/samiol29/vector/internal/events"
	"github.com/samiol29/vector/internal/redact"
	"github.com/samiol29/vector/internal/store"
)

// Schedule from §12.1.
const (
	DefaultDebounce  = 2 * time.Second
	WorkingInterval  = 30 * time.Second
	IdleInterval     = 5 * time.Minute
	PRInterval       = 5 * time.Minute
	DefaultTick      = 10 * time.Second
	defaultParallel  = 4
	negativeCacheTTL = time.Minute
	maxCache         = 2048
)

// Reasons a refresh may carry. Anything else is refused: a reason is a label, never an instruction.
const (
	ReasonTool     = "tool"     // after tool.succeeded for Edit/Write/Bash
	ReasonSession  = "session"  // after session.started
	ReasonPeriodic = "periodic" // the 30 s / 5 min schedule
	ReasonManual   = "manual"   // CLI / tests: no debounce
	ReasonStartup  = "startup"
)

// ErrUnknownRepo means the repository id is not in the repositories table.
var ErrUnknownRepo = errors.New("gitc: unknown repository")

// ErrBadReason means the refresh reason is not one of the fixed labels.
var ErrBadReason = errors.New("gitc: unknown refresh reason")

// Timer is a stoppable timer.
type Timer interface{ Stop() bool }

// Clock is the collector's time source; tests substitute one that fires only when advanced.
type Clock interface {
	Now() time.Time
	AfterFunc(d time.Duration, f func()) Timer
}

type realClock struct{}

func (realClock) Now() time.Time                            { return time.Now() }
func (realClock) AfterFunc(d time.Duration, f func()) Timer { return time.AfterFunc(d, f) }

// FS is the filesystem seam (existence checks only).
type FS interface {
	IsDir(path string) bool
	Exists(path string) bool
}

type osFS struct{}

func (osFS) IsDir(p string) bool  { st, err := os.Stat(p); return err == nil && st.IsDir() }
func (osFS) Exists(p string) bool { _, err := os.Lstat(p); return err == nil }

// Publisher receives committed events (the SSE broker).
type Publisher interface {
	Publish(e contract.EventEnvelope)
}

// Config wires a Collector. Store and Runner are required.
type Config struct {
	Store     *store.Store
	Runner    Runner
	Clock     Clock
	FS        FS
	Publisher Publisher
	Logger    *slog.Logger
	NewID     func(time.Time) string

	Debounce    time.Duration // default 2 s
	MaxParallel int           // concurrent git processes, default 4
	TickEvery   time.Duration // periodic scheduling pass, default 10 s
	NewTicker   func(d time.Duration) (<-chan time.Time, func())

	// ProjectNames overrides a project's display name by repository root (config `[[project]] name`).
	ProjectNames map[string]string
	// AllowedRoots, when non-empty, limits repository discovery to working directories under these roots; other
	// directories become plain path projects.
	AllowedRoots []string
	// GitHubHosts are the hosts `gh` may be used for (default github.com; add GitHub Enterprise hosts explicitly).
	GitHubHosts []string
}

// Collector discovers repositories, keeps their git_states fresh and (opt-in per project) their pull-request status.
type Collector struct {
	cfg Config
	log *slog.Logger
	sem chan struct{}

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	mu    sync.Mutex
	names map[string]string
	repos map[string]*repoState
	cache map[string]cacheEntry
}

type repoState struct {
	timer         Timer
	due           time.Time
	running       bool
	dirty         bool
	gitDir        string
	lastCollected time.Time
	lastPR        time.Time
	ghErr         string
}

// New builds a Collector.
func New(cfg Config) *Collector {
	if cfg.Clock == nil {
		cfg.Clock = realClock{}
	}
	if cfg.FS == nil {
		cfg.FS = osFS{}
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.DiscardHandler)
	}
	if cfg.NewID == nil {
		cfg.NewID = events.NewID
	}
	if cfg.Debounce <= 0 {
		cfg.Debounce = DefaultDebounce
	}
	if cfg.MaxParallel <= 0 {
		cfg.MaxParallel = defaultParallel
	}
	if cfg.TickEvery <= 0 {
		cfg.TickEvery = DefaultTick
	}
	if len(cfg.GitHubHosts) == 0 {
		cfg.GitHubHosts = []string{"github.com"}
	}
	if cfg.NewTicker == nil {
		cfg.NewTicker = func(d time.Duration) (<-chan time.Time, func()) { t := time.NewTicker(d); return t.C, t.Stop }
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Collector{cfg: cfg, log: cfg.Logger, sem: make(chan struct{}, cfg.MaxParallel), ctx: ctx, cancel: cancel, repos: map[string]*repoState{}, cache: map[string]cacheEntry{}, names: cfg.ProjectNames}
}

// Close stops timers and waits for running collections.
func (c *Collector) Close() {
	c.cancel()
	c.mu.Lock()
	for _, rs := range c.repos {
		if rs.timer != nil {
			rs.timer.Stop()
			rs.timer = nil
		}
	}
	c.mu.Unlock()
	c.wg.Wait()
}

// ---------------------------------------------------------------- triggering and debounce

// Refresh asks for a collection of a known repository (the spec's GitCollector.Refresh). It never blocks and never
// runs anything itself: it records the request, and the debounce timer or the scheduler starts the collection.
// repoID must exist in the repositories table; reason must be one of the Reason* labels.
func (c *Collector) Refresh(ctx context.Context, repoID, reason string) error {
	switch reason {
	case ReasonTool, ReasonSession, ReasonPeriodic, ReasonManual, ReasonStartup:
	default:
		return ErrBadReason
	}
	if _, err := store.Repositories.ByID(ctx, c.cfg.Store.Read(), repoID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return ErrUnknownRepo
		}
		return err
	}
	delay := c.cfg.Debounce
	if reason == ReasonManual || reason == ReasonPeriodic || reason == ReasonStartup {
		delay = 0
	}
	c.trigger(repoID, delay)
	return nil
}

// trigger coalesces: at most one timer per repository (the earliest deadline wins) and at most one collection running
// per repository; a trigger that arrives while one runs marks the repository dirty and re-runs it afterwards, so the
// result written last always reflects a collection that started after the newest trigger.
func (c *Collector) trigger(repoID string, delay time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ctx.Err() != nil {
		return
	}
	rs := c.stateLocked(repoID)
	if rs.running {
		rs.dirty = true
		return
	}
	due := c.cfg.Clock.Now().Add(delay)
	if rs.timer != nil {
		if !due.Before(rs.due) {
			return
		}
		rs.timer.Stop()
		rs.timer = nil
	}
	if delay <= 0 {
		c.startLocked(repoID, rs)
		return
	}
	rs.due = due
	rs.timer = c.cfg.Clock.AfterFunc(delay, func() { c.fire(repoID) })
}

func (c *Collector) fire(repoID string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	rs := c.repos[repoID]
	if rs == nil || c.ctx.Err() != nil {
		return
	}
	rs.timer = nil
	if rs.running {
		rs.dirty = true
		return
	}
	c.startLocked(repoID, rs)
}

func (c *Collector) startLocked(repoID string, rs *repoState) {
	rs.running = true
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		select {
		case c.sem <- struct{}{}:
		case <-c.ctx.Done():
			c.finish(repoID)
			return
		}
		func() {
			defer func() {
				<-c.sem
				if r := recover(); r != nil {
					c.log.Error("gitc: panic while collecting", "panic", r)
				}
			}()
			c.collect(c.ctx, repoID)
		}()
		c.finish(repoID)
	}()
}

func (c *Collector) finish(repoID string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	rs := c.repos[repoID]
	rs.running = false
	if rs.dirty && c.ctx.Err() == nil {
		rs.dirty = false
		rs.due = c.cfg.Clock.Now().Add(c.cfg.Debounce)
		rs.timer = c.cfg.Clock.AfterFunc(c.cfg.Debounce, func() { c.fire(repoID) })
	}
}

// Quiesce waits until no collection is running or scheduled to start immediately (tests, shutdown, `vector doctor`).
func (c *Collector) Quiesce(ctx context.Context) error {
	for {
		c.mu.Lock()
		busy := false
		for _, rs := range c.repos {
			if rs.running {
				busy = true
			}
		}
		c.mu.Unlock()
		if !busy {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Millisecond):
		}
	}
}

// Pending reports repositories with a debounce timer armed.
func (c *Collector) Pending() (n int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, rs := range c.repos {
		if rs.timer != nil {
			n++
		}
	}
	return n
}

// ---------------------------------------------------------------- event observer (§12.1 triggers)

var triggerTools = map[string]bool{"Edit": true, "Write": true, "Bash": true}

// Observe is the Publisher hook: tool.succeeded for Edit/Write/Bash and session.started refresh the repository of the
// event's session after the debounce. Everything else is ignored.
func (c *Collector) Observe(e contract.EventEnvelope) {
	if e.SessionID == nil {
		return
	}
	reason := ""
	switch e.Type {
	case contract.EventTypeToolSucceeded:
		var d contract.DataToolSucceeded
		if json.Unmarshal(e.Data, &d) != nil || !triggerTools[d.Tool] {
			return
		}
		reason = ReasonTool
	case contract.EventTypeSessionStarted:
		reason = ReasonSession
	default:
		return
	}
	repoID, ok := c.repoOfSession(*e.SessionID)
	if !ok {
		return
	}
	_ = c.Refresh(c.ctx, repoID, reason)
}

func (c *Collector) repoOfSession(sessionID string) (string, bool) {
	q := c.cfg.Store.Read()
	s, err := store.Sessions.ByID(c.ctx, q, sessionID)
	if err != nil || s.ProjectID == nil {
		return "", false
	}
	p, err := store.Projects.ByID(c.ctx, q, *s.ProjectID)
	if err != nil || p.RepositoryID == nil {
		return "", false
	}
	return *p.RepositoryID, true
}

// ---------------------------------------------------------------- periodic schedule

// Run schedules periodic collections until ctx ends: every 30 s for repositories with a working session, every 5 min
// for other repositories with a session in the last 24 h.
func (c *Collector) Run(ctx context.Context) {
	tick, stop := c.cfg.NewTicker(c.cfg.TickEvery)
	defer stop()
	c.Tick(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick:
			c.Tick(ctx)
		}
	}
}

// Tick runs one scheduling pass.
func (c *Collector) Tick(ctx context.Context) {
	q := c.cfg.Store.Read()
	now := c.cfg.Clock.Now()
	live, err := store.Sessions.NotEnded(ctx, q)
	if err != nil {
		c.log.Warn("gitc: tick: sessions", "err", err)
		return
	}
	ended, err := store.Sessions.EndedSince(ctx, q, now.Add(-24*time.Hour).UnixMilli())
	if err != nil {
		c.log.Warn("gitc: tick: sessions", "err", err)
		return
	}
	working := map[string]bool{} // repository id -> has a working session
	for _, s := range append(live, ended...) {
		if s.ProjectID == nil {
			continue
		}
		p, err := store.Projects.ByID(ctx, q, *s.ProjectID)
		if err != nil || p.RepositoryID == nil {
			continue
		}
		w := s.Status == contract.SessionStatusWorking || s.Status == contract.SessionStatusAwaitingPermission
		working[*p.RepositoryID] = working[*p.RepositoryID] || w
	}
	for repoID, w := range working {
		interval := IdleInterval
		if w {
			interval = WorkingInterval
		}
		if now.Sub(c.lastCollected(ctx, repoID)) >= interval {
			c.trigger(repoID, 0)
		}
	}
}

func (c *Collector) lastCollected(ctx context.Context, repoID string) time.Time {
	c.mu.Lock()
	rs := c.repos[repoID]
	var t time.Time
	if rs != nil {
		t = rs.lastCollected
	}
	c.mu.Unlock()
	if !t.IsZero() {
		return t
	}
	if g, err := store.GitStates.ByRepository(ctx, c.cfg.Store.Read(), repoID); err == nil {
		return time.UnixMilli(g.CollectedAt) // after a restart the stored time stands in
	}
	return time.Time{}
}

// ---------------------------------------------------------------- collection

// CollectNow collects synchronously (the CLI and tests); it shares the per-repository serialisation only by being
// called when nothing else is running for that repository.
func (c *Collector) CollectNow(ctx context.Context, repoID string) error {
	if _, err := store.Repositories.ByID(ctx, c.cfg.Store.Read(), repoID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return ErrUnknownRepo
		}
		return err
	}
	c.collect(ctx, repoID)
	return nil
}

func describe(prefix string, err error) string {
	var msg string
	var ee *ExitError
	switch {
	case errors.Is(err, ErrNotInstalled):
		msg = prefix + " is not installed"
	case errors.Is(err, ErrTimeout):
		msg = prefix + " timed out"
	case errors.Is(err, ErrTooLarge):
		msg = prefix + " output was too large to read"
	case errors.As(err, &ee):
		msg = prefix + ": " + firstLine(ee.Stderr)
		if ee.Stderr == "" {
			msg = fmt.Sprintf("%s: exit status %d", prefix, ee.Code)
		}
	case errors.Is(err, errMalformed):
		msg = prefix + ": malformed output"
	default:
		msg = prefix + ": " + firstLine(err.Error())
	}
	return cleanText(redact.String(msg), 300)
}

func (c *Collector) collect(ctx context.Context, repoID string) {
	q := c.cfg.Store.Read()
	repo, err := store.Repositories.ByID(ctx, q, repoID)
	if err != nil {
		return
	}
	now := c.cfg.Clock.Now()
	if !c.cfg.FS.IsDir(repo.RootPath) {
		c.record(ctx, repoID, nil, "git: repository path is missing or not a directory")
		return
	}
	gitDir, err := c.gitDirOf(ctx, repoID, repo.RootPath)
	if err != nil {
		c.record(ctx, repoID, nil, describe("git", err))
		return
	}
	out, err := c.cfg.Runner.Run(ctx, opStatus(repo.RootPath))
	if err != nil {
		if ctx.Err() != nil {
			return
		}
		c.record(ctx, repoID, nil, describe("git", err))
		return
	}
	st, err := ParseStatus(out)
	if err != nil {
		c.record(ctx, repoID, nil, describe("git", err))
		return
	}
	var commits []Commit
	if st.HeadOID != nil {
		lo, err := c.cfg.Runner.Run(ctx, opLog(repo.RootPath))
		if err == nil {
			commits, err = ParseLog(lo)
		}
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			c.record(ctx, repoID, nil, describe("git", err))
			return
		}
	}
	state := store.GitState{RepositoryID: repoID, Branch: st.Branch, HeadOID: st.HeadOID, Upstream: st.Upstream, Ahead: st.Ahead, Behind: st.Behind,
		Staged: st.Staged, Unstaged: st.Unstaged, Untracked: st.Untracked, Conflicted: st.Conflicted, ChangedFiles: mustJSON(nonNil(st.Files)),
		RecentCommits: mustJSON(nonNilC(commits)), Operation: c.operation(gitDir), CollectedAt: now.UnixMilli()}
	c.record(ctx, repoID, &state, "")

	c.mu.Lock()
	c.stateLocked(repoID).lastCollected = now
	c.mu.Unlock()
	c.collectPR(ctx, repo)
}

func nonNil(f []File) []File {
	if f == nil {
		return []File{}
	}
	return f
}
func nonNilC(f []Commit) []Commit {
	if f == nil {
		return []Commit{}
	}
	return f
}
func mustJSON(v any) string { b, _ := json.Marshal(v); return string(b) }

func (c *Collector) gitDirOf(ctx context.Context, repoID, root string) (string, error) {
	c.mu.Lock()
	if d := c.stateLocked(repoID).gitDir; d != "" {
		c.mu.Unlock()
		return d, nil
	}
	c.mu.Unlock()
	out, err := c.cfg.Runner.Run(ctx, opGitDir(root))
	if err != nil {
		return "", err
	}
	d := strings.TrimRight(string(out), "\n")
	if !filepath.IsAbs(d) || strings.ContainsRune(d, 0) {
		return "", malformed("git dir %q", d)
	}
	c.mu.Lock()
	c.stateLocked(repoID).gitDir = d
	c.mu.Unlock()
	return d, nil
}

// operation detection (§12.1): marker files in the repository's own git directory (per worktree).
func (c *Collector) operation(gitDir string) *string {
	for _, m := range []struct{ path, op string }{{"MERGE_HEAD", "merge"}, {"rebase-merge", "rebase"}, {"rebase-apply", "rebase"}, {"CHERRY_PICK_HEAD", "cherry-pick"}, {"BISECT_LOG", "bisect"}} {
		if c.cfg.FS.Exists(filepath.Join(gitDir, m.path)) {
			op := m.op
			return &op
		}
	}
	return nil
}

// record writes a collection result. A nil state means failure: only the error column changes, so the last good state
// and its timestamp stay visible beside it. A good state clears the git error but keeps a gh error (they share the column).
func (c *Collector) record(ctx context.Context, repoID string, state *store.GitState, errMsg string) {
	c.mu.Lock()
	ghErr := ""
	if rs := c.repos[repoID]; rs != nil {
		ghErr = rs.ghErr
	}
	c.mu.Unlock()
	var env *contract.EventEnvelope
	var wrote bool
	err := c.cfg.Store.Write(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if state == nil {
			return store.GitStates.SetError(ctx, tx, repoID, errMsg, c.cfg.Clock.Now().UnixMilli())
		}
		prev, perr := store.GitStates.ByRepository(ctx, tx, repoID)
		if ghErr != "" {
			state.Error = &ghErr
		}
		if err := store.GitStates.Upsert(ctx, tx, *state); err != nil {
			return err
		}
		wrote = true
		if perr == nil && !changed(prev, *state) {
			return nil
		}
		e, err := c.gitChangedEvent(ctx, tx, repoID, *state)
		env = e
		return err
	})
	if err != nil {
		if ctx.Err() == nil {
			c.log.Warn("gitc: record", "repo", repoID, "wrote", wrote, "err", err)
		}
		return
	}
	if env != nil && c.cfg.Publisher != nil {
		c.cfg.Publisher.Publish(*env)
	}
}

func changed(prev, now store.GitState) bool {
	return prev.Error != nil && now.Error == nil || prev.CollectedAt == 0 || !eqPtr(prev.Branch, now.Branch) || !eqPtr(prev.HeadOID, now.HeadOID) || !eqPtr(prev.Upstream, now.Upstream) ||
		!eqPtrI(prev.Ahead, now.Ahead) || !eqPtrI(prev.Behind, now.Behind) || prev.Staged != now.Staged || prev.Unstaged != now.Unstaged ||
		prev.Untracked != now.Untracked || prev.Conflicted != now.Conflicted || !eqPtr(prev.Operation, now.Operation) || prev.ChangedFiles != now.ChangedFiles
}

func eqPtr(a, b *string) bool {
	return a == nil && b == nil || a != nil && b != nil && *a == *b
}
func eqPtrI(a, b *int) bool {
	return a == nil && b == nil || a != nil && b != nil && *a == *b
}

// gitChangedEvent builds the git.changed event for the repository's project (§9.2).
func (c *Collector) gitChangedEvent(ctx context.Context, tx *sql.Tx, repoID string, s store.GitState) (*contract.EventEnvelope, error) {
	opts := []events.Option{events.WithSource(contract.EventSource{Kind: contract.SourceKindCollector, Name: "git"})}
	if projs, err := store.Projects.List(ctx, tx); err == nil {
		for _, p := range projs {
			if p.RepositoryID != nil && *p.RepositoryID == repoID {
				opts = append(opts, events.WithProject(p.ID))
				break
			}
		}
	}
	ev, err := events.New(contract.EventTypeGitChanged, contract.DataGitChanged{Staged: s.Staged, Unstaged: s.Unstaged, Untracked: s.Untracked, Conflicted: s.Conflicted,
		Branch: s.Branch, Ahead: s.Ahead, Behind: s.Behind, Operation: s.Operation}, opts...)
	if err != nil {
		return nil, err
	}
	seq, err := store.Events.Insert(ctx, tx, ev)
	if err != nil {
		return nil, err
	}
	env := ev.Envelope(seq)
	return &env, nil
}

type txT = *sql.Tx

func (c *Collector) stateLocked(repoID string) *repoState {
	rs := c.repos[repoID]
	if rs == nil {
		rs = &repoState{}
		c.repos[repoID] = rs
	}
	return rs
}
