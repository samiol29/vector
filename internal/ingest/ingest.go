// Package ingest is the daemon's intake: socket and spool frames go in, normalized and stored events and
// session state come out (§4 "ingest", §6.5). One goroutine drains a bounded queue and applies frames in
// batches (at most 50 frames or 20 ms) as a single write transaction, a savepoint per frame, so one bad
// frame never costs its neighbours.
package ingest

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/samiol29/vector/internal/claude/adapter"
	"github.com/samiol29/vector/internal/contract"
	"github.com/samiol29/vector/internal/ipc"
	"github.com/samiol29/vector/internal/sessions"
	"github.com/samiol29/vector/internal/store"
)

// ProjectResolver maps a working directory to a project (the git collector supplies the repo-aware one).
type ProjectResolver interface {
	Resolve(ctx context.Context, cwd string) (sessions.ResolvedProject, bool)
}

// Publisher receives events after they are committed (the SSE broker).
type Publisher interface {
	Publish(e contract.EventEnvelope)
}

// ToolEvent is a finished tool call observed on a hook (the arbiter correlates it with permission requests, §7.4).
type ToolEvent struct {
	SessionID       string // Vector session id
	ClaudeSessionID string
	Tool            string
	InputHash       string
	Failed          bool
	At              time.Time
}

// ToolEvents is called inside the frame's transaction for PostToolUse / PostToolUseFailure.
type ToolEvents interface {
	OnToolEvent(ctx context.Context, tx *sql.Tx, ev ToolEvent) error
}

// ToolEventsCommitted is optionally implemented by ToolEvents: AfterCommit runs once a batch containing tool events
// has committed (never for a rolled-back batch), so the arbiter can wake held requests only when its writes are visible.
type ToolEventsCommitted interface{ AfterCommit() }

// Config wires a Pipeline.
type Config struct {
	Store       *store.Store
	Adapter     adapter.Adapter
	Sessions    *sessions.Manager
	Resolver    ProjectResolver // default sessions.PathResolver
	Publisher   Publisher
	ToolEvents  ToolEvents
	OnChange    func(sessions.StatusChange) // after commit
	Logger      *slog.Logger
	QueueSize   int           // default 4096 (§6.5)
	MaxBatch    int           // default 50
	BatchWindow time.Duration // default 20 ms
	EnqueueWait time.Duration // how long Hook waits on a full queue before dropping, default 250 ms
}

// Pipeline is the ingest path. It implements the Hook half of ipc.Handler.
type Pipeline struct {
	cfg  Config
	log  *slog.Logger
	q    chan *item
	done chan struct{}

	processed atomic.Uint64
	dropped   atomic.Uint64
	failed    atomic.Uint64
}

type item struct {
	frame ipc.Frame
	meta  ipc.Meta
	done  chan error // non-nil for synchronous processing
}

// New returns a Pipeline; call Run to start draining.
func New(cfg Config) *Pipeline {
	if cfg.QueueSize == 0 {
		cfg.QueueSize = 4096
	}
	if cfg.MaxBatch == 0 {
		cfg.MaxBatch = 50
	}
	if cfg.BatchWindow == 0 {
		cfg.BatchWindow = 20 * time.Millisecond
	}
	if cfg.EnqueueWait == 0 {
		cfg.EnqueueWait = 250 * time.Millisecond
	}
	if cfg.Resolver == nil {
		cfg.Resolver = sessions.PathResolver{}
	}
	lg := cfg.Logger
	if lg == nil {
		lg = slog.Default()
	}
	return &Pipeline{cfg: cfg, log: lg, q: make(chan *item, cfg.QueueSize), done: make(chan struct{})}
}

// Run drains the queue until ctx is cancelled, then flushes what is queued and returns.
func (p *Pipeline) Run(ctx context.Context) {
	defer close(p.done)
	for {
		select {
		case it := <-p.q:
			p.runBatch(it)
		case <-ctx.Done():
			for {
				select {
				case it := <-p.q:
					p.runBatch(it)
				default:
					return
				}
			}
		}
	}
}

// Wait blocks until Run has returned.
func (p *Pipeline) Wait() { <-p.done }

// Stats reports counters: frames committed, dropped on a full queue, and failed to apply.
func (p *Pipeline) Stats() (processed, dropped, failed uint64) {
	return p.processed.Load(), p.dropped.Load(), p.failed.Load()
}

// Hook enqueues a one-way hook frame (ipc.Handler). It never blocks Claude Code: the shim already returned.
func (p *Pipeline) Hook(_ context.Context, f ipc.Frame, m ipc.Meta) {
	it := &item{frame: f, meta: m}
	select {
	case p.q <- it:
		return
	default:
	}
	t := time.NewTimer(p.cfg.EnqueueWait)
	defer t.Stop()
	select {
	case p.q <- it:
	case <-t.C:
		p.dropped.Add(1)
		p.log.Error("ingest queue full: dropping hook frame", "event", deref(f.Event))
	}
}

// Process applies one frame and returns after its transaction committed (spool replay: "delete each file
// after its last frame commits", and PermissionRequest facts). Frames are applied in queue order.
func (p *Pipeline) Process(ctx context.Context, f ipc.Frame, m ipc.Meta) error {
	it := &item{frame: f, meta: m, done: make(chan error, 1)}
	select {
	case p.q <- it:
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case err := <-it.done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// ErrFrameRejected marks a failure specific to one frame (it could not be applied); the store itself is fine.
// Replaying such a frame again can never succeed, so spool replay skips it instead of retrying forever.
var ErrFrameRejected = errors.New("ingest: frame rejected")

// ProcessBatch applies frames and returns once every one has committed. A frame that cannot be applied is
// counted and skipped (ErrFrameRejected is not returned); a store failure is returned so the caller retries.
func (p *Pipeline) ProcessBatch(ctx context.Context, frames []ipc.Frame, at time.Time) error {
	items := make([]*item, len(frames))
	for i, f := range frames {
		items[i] = &item{frame: f, meta: ipc.MetaOf(f, at), done: make(chan error, 1)}
		select {
		case p.q <- items[i]:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	var first error
	for _, it := range items {
		select {
		case err := <-it.done:
			if err != nil && !errors.Is(err, ErrFrameRejected) && first == nil {
				first = err
			}
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return first
}

type prepared struct {
	it    *item
	frame sessions.Frame
	hook  string
	err   error
}

func (p *Pipeline) runBatch(first *item) {
	batch := []*item{first}
	timer := time.NewTimer(p.cfg.BatchWindow)
	defer timer.Stop()
collect:
	for len(batch) < p.cfg.MaxBatch {
		select {
		case it := <-p.q:
			batch = append(batch, it)
		case <-timer.C:
			break collect
		}
	}
	ctx := context.Background()
	preps := make([]prepared, len(batch))
	for i, it := range batch {
		preps[i] = p.prepare(ctx, it)
	}
	var outcomes []sessions.Outcome
	errs := make([]error, len(batch))
	werr := p.cfg.Store.Write(ctx, func(ctx context.Context, tx *sql.Tx) error {
		outcomes = make([]sessions.Outcome, len(preps))
		for i, pr := range preps {
			if pr.err != nil {
				errs[i] = fmt.Errorf("%w: %w", ErrFrameRejected, pr.err)
				continue
			}
			if err := p.applyOne(ctx, tx, pr, &outcomes[i]); err != nil {
				errs[i] = fmt.Errorf("%w: %w", ErrFrameRejected, err)
			}
		}
		return nil // per-frame failures were rolled back to their savepoint; the rest commits
	})
	if tc, ok := p.cfg.ToolEvents.(ToolEventsCommitted); ok && werr == nil {
		tc.AfterCommit()
	}
	for i, it := range batch {
		err := errs[i]
		if werr != nil {
			err = werr
		}
		if err != nil {
			p.failed.Add(1)
			p.log.Error("ingest: frame not stored", "event", preps[i].hook, "err", err)
		} else {
			p.processed.Add(1)
			p.publish(outcomes[i])
		}
		if it.done != nil {
			it.done <- err
		}
	}
}

// applyOne runs the manager for one frame inside a savepoint.
func (p *Pipeline) applyOne(ctx context.Context, tx *sql.Tx, pr prepared, out *sessions.Outcome) (err error) {
	if _, err := tx.ExecContext(ctx, "SAVEPOINT frame"); err != nil {
		return err
	}
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("ingest: panic applying %s: %v", pr.hook, r)
		}
		if err != nil {
			_, _ = tx.ExecContext(ctx, "ROLLBACK TO frame")
		}
		_, _ = tx.ExecContext(ctx, "RELEASE frame")
	}()
	o, err := p.cfg.Sessions.Apply(ctx, tx, pr.frame)
	if err != nil {
		return err
	}
	*out = o
	f := pr.frame.Result.Facts
	if p.cfg.ToolEvents != nil && o.SessionID != "" && (f.Hook == "PostToolUse" || f.Hook == "PostToolUseFailure") && !f.ParseError {
		if err := p.cfg.ToolEvents.OnToolEvent(ctx, tx, ToolEvent{SessionID: o.SessionID, ClaudeSessionID: f.ClaudeSessionID, Tool: f.ToolName,
			InputHash: f.ToolInput.InputHash, Failed: f.Hook == "PostToolUseFailure", At: pr.frame.Meta.ReceivedAt}); err != nil {
			return err
		}
	}
	return nil
}

func (p *Pipeline) publish(o sessions.Outcome) {
	if p.cfg.Publisher != nil {
		for _, e := range o.Events {
			p.cfg.Publisher.Publish(e)
		}
	}
	if p.cfg.OnChange != nil {
		for _, c := range o.Changes {
			p.cfg.OnChange(c)
		}
	}
}

// prepare normalizes one frame and resolves its project, all outside the write transaction.
func (p *Pipeline) prepare(ctx context.Context, it *item) prepared {
	hook := deref(it.frame.Event)
	pr := prepared{it: it, hook: hook}
	if it.meta.ReceivedAt.IsZero() {
		it.meta.ReceivedAt = time.Now()
	}
	res := p.cfg.Adapter.Normalize(hook, it.frame.Raw, it.meta, subagentLookup{p.cfg.Store})
	status := "ok"
	switch f := res.Facts; {
	case f.ParseError:
		status = "parse_error"
	case f.UnknownEvent:
		status = "unknown_event"
	case f.Dropped:
		status = "dropped"
	case hasWarning(res, "unknown_field"):
		status = "unknown_fields"
	}
	fr := sessions.Frame{Result: res, Meta: it.meta, Raw: p.cfg.Adapter.StorableRaw(hook, it.frame.Raw), ParseStatus: status}
	cwd := res.Facts.Cwd
	if res.Facts.Hook == "CwdChanged" && res.Facts.NewCwd != "" {
		cwd = res.Facts.NewCwd
	}
	if cwd != "" && !res.Facts.ParseError && !res.Facts.Dropped {
		if rp, ok := p.cfg.Resolver.Resolve(ctx, cwd); ok {
			fr.Project = &rp
		}
	}
	pr.frame = fr
	return pr
}

func hasWarning(r adapter.Result, code string) bool {
	for _, w := range r.Warnings {
		if w.Code == code {
			return true
		}
	}
	return false
}

// subagentLookup answers the adapter's "is this subagent open?" from the read pool.
type subagentLookup struct{ s *store.Store }

func (l subagentLookup) SubagentOpen(claudeSessionID, agentID string) bool {
	ok, err := store.Subagents.IsRunningByClaude(context.Background(), l.s.Read(), claudeSessionID, agentID)
	return err == nil && ok
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
