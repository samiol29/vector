package checks

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/samiol29/vector/internal/contract"
	"github.com/samiol29/vector/internal/events"
	"github.com/samiol29/vector/internal/store"
)

// Defaults.
const (
	DefaultParallel  = 4
	DefaultKillGrace = 3 * time.Second
)

// Timer is a stoppable one-shot timer; Clock is the runner's time source (tests fire timers by hand).
type Timer interface {
	C() <-chan time.Time
	Stop() bool
}

// Clock supplies time and timers.
type Clock interface {
	Now() time.Time
	NewTimer(d time.Duration) Timer
}

type realClock struct{}

func (realClock) Now() time.Time { return time.Now() }
func (realClock) NewTimer(d time.Duration) Timer {
	if d < 0 {
		d = 0
	}
	return realTimer{time.NewTimer(d)}
}

type realTimer struct{ t *time.Timer }

func (r realTimer) C() <-chan time.Time { return r.t.C }
func (r realTimer) Stop() bool          { return r.t.Stop() }

// Publisher receives committed events (the SSE broker).
type Publisher interface {
	Publish(e contract.EventEnvelope)
}

// Notifier is told about failed runs so phase 12 can alert. It is called for phone-, cli- and schedule-triggered runs
// that ended failed or timed_out, never for observed runs, on its own goroutine after the result is committed.
type Notifier interface {
	CheckFailed(ctx context.Context, def Definition, run store.CheckRun)
}

// Config wires a Runner. Store is required.
type Config struct {
	Store       *store.Store
	Clock       Clock
	Env         []string // the owner's login environment (CaptureLoginEnv); nil falls back to PATH and HOME of the daemon
	Publisher   Publisher
	Notifier    Notifier
	MaxParallel int           // checks running at once across projects (one per project), default 4
	KillGrace   time.Duration // SIGTERM → SIGKILL delay, default 3 s
	Logger      *slog.Logger
	NewID       func(time.Time) string
}

// Runner executes configured checks.
type Runner struct {
	cfg Config
	log *slog.Logger
	ctx context.Context
	end context.CancelFunc
	wg  sync.WaitGroup

	mu      sync.Mutex
	defs    map[string]Definition // by id: the only things that can run
	closed  bool
	jobs    map[string]*job // queued and running, by run id
	waiting []*job          // queued, in arrival order
	busy    map[string]*job // project path → its running job
	running int
	envPath string

	obs    chan obsMsg
	obsMap map[string]string // tool_use_id → observed run id (bounded)
}

type job struct {
	id       string
	def      Definition
	trigger  contract.CheckTrigger
	cancel   context.CancelFunc
	ctx      context.Context
	reason   string // "" | "cancel" | "timeout" | "removed" | "shutdown"
	reasonMu sync.Mutex
}

func (j *job) setReason(r string) {
	j.reasonMu.Lock()
	if j.reason == "" {
		j.reason = r
	}
	j.reasonMu.Unlock()
}

func (j *job) why() string { j.reasonMu.Lock(); defer j.reasonMu.Unlock(); return j.reason }

// New builds a Runner with no definitions; call Reload to load the configuration.
func New(cfg Config) *Runner {
	if cfg.Clock == nil {
		cfg.Clock = realClock{}
	}
	if cfg.MaxParallel <= 0 {
		cfg.MaxParallel = DefaultParallel
	}
	if cfg.KillGrace <= 0 {
		cfg.KillGrace = DefaultKillGrace
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.DiscardHandler)
	}
	if cfg.NewID == nil {
		cfg.NewID = events.NewID
	}
	if len(cfg.Env) == 0 {
		cfg.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + os.Getenv("HOME")}
	}
	ctx, end := context.WithCancel(context.Background())
	r := &Runner{cfg: cfg, log: cfg.Logger, ctx: ctx, end: end, defs: map[string]Definition{}, jobs: map[string]*job{}, busy: map[string]*job{}, obsMap: map[string]string{}}
	r.envPath = pathOf(cfg.Env)
	r.startObserver()
	return r
}

func pathOf(env []string) string {
	for _, e := range env {
		if strings.HasPrefix(e, "PATH=") {
			return e[5:]
		}
	}
	return ""
}

// Recover marks runs a previous daemon left queued or running as cancelled (§6.4); call it once before serving.
func (r *Runner) Recover(ctx context.Context) error {
	return r.cfg.Store.Write(ctx, func(ctx context.Context, tx *sql.Tx) error {
		_, err := store.CheckRuns.FailInterrupted(ctx, tx, r.cfg.Clock.Now().UnixMilli())
		return err
	})
}

// Definitions returns the loaded definitions.
func (r *Runner) Definitions() []Definition {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]Definition, 0, len(r.defs))
	for _, d := range r.defs {
		out = append(out, d)
	}
	return out
}

// Reload validates the configuration and, only if all of it is valid, mirrors it into the store and swaps it in
// atomically (`vector checks reload`; the phone cannot do this). An invalid configuration changes nothing and returns a
// *ConfigError. Queued and running runs whose definition was removed or changed are cancelled.
func (r *Runner) Reload(ctx context.Context, projects []ProjectConfig) error {
	defs, err := Load(projects)
	if err != nil {
		return err
	}
	now := r.cfg.Clock.Now()
	var rows []store.CheckDefinition
	if err := r.cfg.Store.WriteNow(ctx, func(ctx context.Context, tx *sql.Tx) error {
		ids := map[string]string{}
		for _, p := range projects {
			sp, err := store.Projects.Upsert(ctx, tx, store.Project{ID: r.cfg.NewID(now), Name: p.Name, Path: p.Path, PRTracking: p.PRTracking, CreatedAt: now.UnixMilli(), UpdatedAt: now.UnixMilli()})
			if err != nil {
				return err
			}
			ids[p.Name] = sp.ID
		}
		for _, d := range defs {
			rows = append(rows, store.CheckDefinition{ID: d.ID, ProjectID: ids[d.ProjectName], Name: d.Name, Kind: d.Kind, ArgvJSON: d.ArgvJSON(), TimeoutS: d.TimeoutS, RemoteTrigger: d.RemoteTrigger, ConfigHash: d.Hash})
		}
		return store.CheckDefinitions.Replace(ctx, tx, rows)
	}); err != nil {
		return fmt.Errorf("checks: mirror configuration: %w", err)
	}
	next := make(map[string]Definition, len(defs))
	for _, d := range defs {
		next[d.ID] = d
	}
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return ErrClosed
	}
	r.defs = next
	var stale []*job
	for _, j := range r.jobs {
		if cur, ok := next[j.def.ID]; !ok || cur.Hash != j.def.Hash {
			stale = append(stale, j)
		}
	}
	r.mu.Unlock()
	for _, j := range stale {
		r.cancelJob(j, "removed")
	}
	return nil
}

// ---------------------------------------------------------------- triggering

// Run queues a configured check (api.CheckRunner). Only phone, cli and schedule triggers exist here; the phone trigger
// additionally needs remote_trigger. One run per project at a time; one queued run per check: a second trigger while
// one is queued returns the queued run, a trigger while one is running queues a follow-up.
func (r *Runner) Run(ctx context.Context, checkID string, trigger contract.CheckTrigger) (string, error) {
	switch trigger {
	case contract.CheckTriggerPhone, contract.CheckTriggerCLI, contract.CheckTriggerSchedule:
	default:
		return "", ErrBadTrigger
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return "", ErrClosed
	}
	def, ok := r.defs[checkID]
	if !ok {
		return "", ErrUnknownCheck
	}
	if trigger == contract.CheckTriggerPhone && !def.RemoteTrigger {
		return "", ErrNotRemote
	}
	for _, j := range r.waiting {
		if j.def.ID == checkID {
			return j.id, nil
		}
	}
	proj, err := store.Projects.ByPath(ctx, r.cfg.Store.Read(), def.ProjectPath)
	if err != nil {
		return "", fmt.Errorf("checks: project of %s: %w", checkID, err)
	}
	now := r.cfg.Clock.Now()
	j := &job{id: r.cfg.NewID(now), def: def, trigger: trigger}
	j.ctx, j.cancel = context.WithCancel(r.ctx)
	id := def.ID
	row := store.CheckRun{ID: j.id, CheckID: &id, ProjectID: proj.ID, Trigger: trigger, State: contract.CheckStateQueued}
	if err := r.cfg.Store.WriteNow(ctx, func(ctx context.Context, tx *sql.Tx) error { return store.CheckRuns.Insert(ctx, tx, row) }); err != nil {
		j.cancel()
		return "", err
	}
	r.jobs[j.id] = j
	r.waiting = append(r.waiting, j)
	r.pumpLocked()
	return j.id, nil
}

// pumpLocked starts every waiting job whose project is idle while the global limit allows.
func (r *Runner) pumpLocked() {
	if r.closed {
		return
	}
	rest := r.waiting[:0]
	for _, j := range r.waiting {
		if r.running < r.cfg.MaxParallel && r.busy[j.def.ProjectPath] == nil {
			r.busy[j.def.ProjectPath] = j
			r.running++
			r.wg.Add(1)
			go r.execute(j)
			continue
		}
		rest = append(rest, j)
	}
	r.waiting = rest
}

// Cancel stops a queued or running run (api.CheckRunner). A finished run is ErrNotCancellable.
func (r *Runner) Cancel(ctx context.Context, runID string) error {
	r.mu.Lock()
	j := r.jobs[runID]
	r.mu.Unlock()
	if j == nil {
		run, err := store.CheckRuns.Get(ctx, r.cfg.Store.Read(), runID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return ErrUnknownRun
			}
			return err
		}
		if run.State == contract.CheckStateQueued || run.State == contract.CheckStateRunning {
			return nil // an orphan of a previous daemon: Recover handles it
		}
		return ErrNotCancellable
	}
	r.cancelJob(j, "cancel")
	return nil
}

// cancelJob cancels a queued job immediately and signals a running one.
func (r *Runner) cancelJob(j *job, reason string) {
	j.setReason(reason)
	r.mu.Lock()
	queued := false
	for i, w := range r.waiting {
		if w == j {
			r.waiting = append(r.waiting[:i], r.waiting[i+1:]...)
			delete(r.jobs, j.id)
			queued = true
			break
		}
	}
	r.mu.Unlock()
	j.cancel()
	if queued {
		r.finishRow(j, contract.CheckStateCancelled, nil, note("cancelled before it started ("+reason+")"), nil)
	}
}

// Close cancels everything, kills running process groups and waits for them; the runner then refuses new work.
func (r *Runner) Close() {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return
	}
	r.closed = true
	all := make([]*job, 0, len(r.jobs))
	for _, j := range r.jobs {
		all = append(all, j)
	}
	r.mu.Unlock()
	for _, j := range all {
		r.cancelJob(j, "shutdown")
	}
	r.end()
	r.wg.Wait()
	r.stopObserver()
}

// ---------------------------------------------------------------- execution

func note(s string) *string { return &s }

// execute runs one job to completion; it owns the project slot until it returns.
func (r *Runner) execute(j *job) {
	defer r.wg.Done()
	defer func() {
		if rec := recover(); rec != nil {
			r.log.Error("checks: panic while running", "check", j.def.ID, "panic", rec)
			r.finishRow(j, contract.CheckStateFailed, nil, note("internal error while running the check"), nil)
		}
		r.mu.Lock()
		delete(r.jobs, j.id)
		delete(r.busy, j.def.ProjectPath)
		r.running--
		r.pumpLocked()
		r.mu.Unlock()
	}()
	if j.ctx.Err() != nil { // cancelled between queueing and starting
		r.finishRow(j, contract.CheckStateCancelled, nil, note("cancelled before it started ("+j.why()+")"), nil)
		return
	}
	head, dirty := r.gitInfo(j.def)
	started := r.cfg.Clock.Now()
	if err := r.markRunning(j, started, head, dirty); err != nil {
		r.log.Warn("checks: cannot record start; not running", "check", j.def.ID, "err", err)
		r.finishRow(j, contract.CheckStateFailed, nil, note("could not record the start of the run: storage unavailable"), nil)
		return
	}
	res := r.exec(j)
	r.finishRow(j, res.state, res.exit, &res.tail, &started)
}

type result struct {
	state contract.CheckState
	exit  *int
	tail  string
}

func (r *Runner) exec(j *job) result {
	d := j.def
	startFail := func(msg string) result {
		return result{state: contract.CheckStateFailed, tail: renderTail([]byte("could not start: "+msg+"\n"), false)}
	}
	if st, err := os.Stat(d.ProjectPath); err != nil || !st.IsDir() {
		return startFail("project directory is missing")
	}
	exe, err := r.lookPath(d.Argv[0])
	if err != nil {
		return startFail(err.Error())
	}
	cmd := exec.CommandContext(context.Background(), exe, d.Argv[1:]...) //nolint:gosec // argv comes only from a validated Definition; the process is stopped by group signals (terminate), not by a context
	cmd.Dir = d.ProjectPath
	cmd.Env = append([]string(nil), r.cfg.Env...)
	out := &ring{}
	cmd.Stdout, cmd.Stderr = out, out
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.WaitDelay = r.cfg.KillGrace + time.Second // a grandchild holding the pipe cannot hang Wait
	if err := cmd.Start(); err != nil {
		return startFail(describeStart(err))
	}
	pgid := cmd.Process.Pid
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()

	timer := r.cfg.Clock.NewTimer(time.Duration(d.TimeoutS) * time.Second)
	defer timer.Stop()
	var waitErr error
	killed := "" // set only when this function stopped the process; a run that finished by itself is judged by its exit
	select {
	case waitErr = <-done:
	case <-timer.C():
		j.setReason("timeout")
		killed = "timeout"
		waitErr = r.terminate(pgid, done)
	case <-j.ctx.Done():
		j.setReason("cancel")
		killed = j.why()
		waitErr = r.terminate(pgid, done)
	}
	_ = syscall.Kill(-pgid, syscall.SIGKILL) // nothing the check started may outlive it

	res := result{tail: out.Tail()}
	switch killed {
	case "":
	case "timeout":
		res.state = contract.CheckStateTimedOut
		res.tail += fmt.Sprintf("[killed: timed out after %ds]\n", d.TimeoutS)
		return res
	default:
		res.state = contract.CheckStateCancelled
		res.tail += "[cancelled: " + killed + "]\n"
		return res
	}
	var ee *exec.ExitError
	switch {
	case waitErr == nil:
		zero := 0
		res.state, res.exit = contract.CheckStatePassed, &zero
	case errors.As(waitErr, &ee):
		code := ee.ExitCode()
		if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			code = 128 + int(ws.Signal())
			res.tail += fmt.Sprintf("[terminated by signal %s]\n", ws.Signal())
		}
		res.state, res.exit = contract.CheckStateFailed, &code
	default:
		res.state = contract.CheckStateFailed
		res.tail += "[failed while waiting for the process: " + firstLine(waitErr.Error()) + "]\n"
	}
	return res
}

// terminate stops the process group: SIGTERM, then SIGKILL after the grace period. It returns Wait's result.
func (r *Runner) terminate(pgid int, done <-chan error) error {
	_ = syscall.Kill(-pgid, syscall.SIGTERM)
	grace := r.cfg.Clock.NewTimer(r.cfg.KillGrace)
	defer grace.Stop()
	select {
	case err := <-done:
		return err
	case <-grace.C():
	}
	_ = syscall.Kill(-pgid, syscall.SIGKILL)
	return <-done
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

func describeStart(err error) string {
	switch {
	case errors.Is(err, os.ErrPermission):
		return "permission denied"
	case errors.Is(err, os.ErrNotExist):
		return "executable not found"
	}
	return firstLine(err.Error())
}

// lookPath resolves argv[0]: an absolute path as is, a bare name through the login PATH, ignoring relative PATH
// entries so a binary planted in the project directory is never picked up.
func (r *Runner) lookPath(name string) (string, error) {
	if filepath.IsAbs(name) {
		return checkExec(name)
	}
	for _, dir := range filepath.SplitList(r.envPath) {
		if !filepath.IsAbs(dir) {
			continue
		}
		if p, err := checkExec(filepath.Join(dir, name)); err == nil {
			return p, nil
		}
	}
	return "", errors.New("executable not found in the login PATH")
}

func checkExec(p string) (string, error) {
	st, err := os.Stat(p)
	switch {
	case err != nil:
		return "", describeErr(err)
	case st.IsDir() || st.Mode()&0o111 == 0:
		return "", errors.New("permission denied (not an executable file)")
	}
	return p, nil
}

func describeErr(err error) error {
	if errors.Is(err, os.ErrNotExist) {
		return errors.New("executable not found")
	}
	if errors.Is(err, os.ErrPermission) {
		return errors.New("permission denied")
	}
	return err
}

// ---------------------------------------------------------------- persistence

func (r *Runner) gitInfo(d Definition) (head *string, dirty *bool) {
	ctx, cancel := context.WithTimeout(r.ctx, 2*time.Second)
	defer cancel()
	q := r.cfg.Store.Read()
	p, err := store.Projects.ByPath(ctx, q, d.ProjectPath)
	if err != nil || p.RepositoryID == nil {
		return nil, nil
	}
	g, err := store.GitStates.ByRepository(ctx, q, *p.RepositoryID)
	if err != nil || g.Error != nil || g.HeadOID == nil {
		return nil, nil // unknown is recorded as unknown, never guessed
	}
	dv := g.Staged+g.Unstaged+g.Untracked+g.Conflicted > 0
	return g.HeadOID, &dv
}

func (r *Runner) markRunning(j *job, at time.Time, head *string, dirty *bool) error {
	var env *contract.EventEnvelope
	err := r.cfg.Store.WriteNow(r.ctx, func(ctx context.Context, tx *sql.Tx) error {
		run, err := store.CheckRuns.Get(ctx, tx, j.id)
		if err != nil {
			return err
		}
		ms := at.UnixMilli()
		run.State, run.StartedAt, run.HeadOID, run.Dirty = contract.CheckStateRunning, &ms, head, dirty
		if err := store.CheckRuns.Update(ctx, tx, run); err != nil {
			return err
		}
		env, err = r.addEvent(ctx, tx, run.ProjectID, contract.EventTypeCheckStarted, contract.DataCheck{State: contract.CheckStateRunning, CheckID: run.CheckID}, "")
		return err
	})
	if err == nil && env != nil && r.cfg.Publisher != nil {
		r.cfg.Publisher.Publish(*env)
	}
	return err
}

// finishRow stores the final state, retrying once, then publishes and notifies. A run that cannot be recorded is logged
// and left for Recover at the next start; it is never recorded as passed.
func (r *Runner) finishRow(j *job, state contract.CheckState, exit *int, tail *string, started *time.Time) {
	var env *contract.EventEnvelope
	var run store.CheckRun
	write := func() error {
		return r.cfg.Store.WriteNow(context.WithoutCancel(r.ctx), func(ctx context.Context, tx *sql.Tx) error {
			var err error
			if run, err = store.CheckRuns.Get(ctx, tx, j.id); err != nil {
				return err
			}
			fin := r.cfg.Clock.Now().UnixMilli()
			run.State, run.ExitCode, run.FinishedAt, run.OutputTail = state, exit, &fin, tail
			if err := store.CheckRuns.Update(ctx, tx, run); err != nil {
				return err
			}
			sev := ""
			if state == contract.CheckStateFailed || state == contract.CheckStateTimedOut {
				sev = "warning"
			}
			env, err = r.addEvent(ctx, tx, run.ProjectID, contract.EventTypeCheckFinished, contract.DataCheck{State: state, CheckID: run.CheckID, ExitCode: exit}, sev)
			return err
		})
	}
	err := write()
	if err != nil {
		err = write()
	}
	if err != nil {
		r.log.Error("checks: cannot record result", "check", j.def.ID, "run", j.id, "err", err)
		return
	}
	if env != nil && r.cfg.Publisher != nil {
		r.cfg.Publisher.Publish(*env)
	}
	if r.cfg.Notifier != nil && (state == contract.CheckStateFailed || state == contract.CheckStateTimedOut) && j.trigger != contract.CheckTriggerObservedClaude {
		r.wg.Add(1)
		go func() {
			defer r.wg.Done()
			defer func() {
				if rec := recover(); rec != nil {
					r.log.Error("checks: notifier panic", "panic", rec)
				}
			}()
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			r.cfg.Notifier.CheckFailed(ctx, j.def, run)
		}()
	}
}

func (r *Runner) addEvent(ctx context.Context, tx *sql.Tx, projectID, typ string, data any, severity string) (*contract.EventEnvelope, error) {
	now := r.cfg.Clock.Now()
	opts := []events.Option{events.WithProject(projectID), events.WithTimes(now, now), events.WithID(r.cfg.NewID(now)),
		events.WithSource(contract.EventSource{Kind: contract.SourceKindCollector, Name: "checks"})}
	if severity != "" {
		opts = append(opts, events.WithSeverity(contract.Severity(severity)))
	}
	ev, err := events.New(typ, data, opts...)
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
