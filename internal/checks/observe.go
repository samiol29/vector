package checks

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"
	"time"

	"github.com/samiol29/vector/internal/contract"
	"github.com/samiol29/vector/internal/store"
)

// Passive observation (§12.2): when Claude runs, in a project, a Bash command that starts with a configured check's argv,
// Vector records a check_runs row (trigger observed_claude, state observed, no check_id) and finishes it from
// tool.succeeded / tool.failed. It never executes anything and never overrides a real run: observed rows have no
// check_id, so the per-check "latest run" and project health ignore them. The exit code is unverified (U10), so it is
// not stored; the outcome is the last line of output_tail.

const (
	obsQueue   = 256
	obsMapSize = 1024
)

type obsMsg struct {
	started bool
	env     contract.EventEnvelope
}

func (r *Runner) startObserver() {
	r.obs = make(chan obsMsg, obsQueue)
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		for {
			select {
			case m := <-r.obs:
				r.handleObs(m)
			case <-r.ctx.Done():
				return
			}
		}
	}()
}

func (r *Runner) stopObserver() {}

// Observe is a Publisher hook (fan it out next to the SSE broker). It only queues; a full queue drops the observation
// rather than slow the ingest path.
func (r *Runner) Observe(e contract.EventEnvelope) {
	if e.SessionID == nil || e.ProjectID == nil {
		return
	}
	switch e.Type {
	case contract.EventTypeToolStarted:
		var d contract.DataToolStarted
		if json.Unmarshal(e.Data, &d) != nil || d.Tool != "Bash" {
			return
		}
		select {
		case r.obs <- obsMsg{started: true, env: e}:
		default:
			r.log.Warn("checks: observation queue full; dropping")
		}
	case contract.EventTypeToolSucceeded, contract.EventTypeToolFailed:
		select {
		case r.obs <- obsMsg{env: e}:
		default:
			r.log.Warn("checks: observation queue full; dropping")
		}
	}
}

// MatchObserved returns the check whose argv the command starts with, if any: the command's words, split into the
// segments of a compound command (&& || ; | newline), must begin with every word of argv.
func MatchObserved(command string, defs []Definition) (Definition, bool) {
	for _, seg := range segments(command) {
		words := strings.Fields(seg)
		for _, d := range defs {
			if hasPrefix(words, d.Argv) {
				return d, true
			}
		}
	}
	return Definition{}, false
}

func hasPrefix(words, argv []string) bool {
	if len(words) < len(argv) {
		return false
	}
	for i, a := range argv {
		if words[i] != a {
			return false
		}
	}
	return true
}

var splitter = strings.NewReplacer("&&", "\n", "||", "\n", ";", "\n", "|", "\n")

func segments(cmd string) []string {
	var out []string
	for _, s := range strings.Split(splitter.Replace(cmd), "\n") {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func (r *Runner) handleObs(m obsMsg) {
	defer func() {
		if rec := recover(); rec != nil {
			r.log.Error("checks: observer panic", "panic", rec)
		}
	}()
	e := m.env
	toolUse := ""
	if e.Source.ToolUseID != nil {
		toolUse = *e.Source.ToolUseID
	}
	if m.started {
		r.observeStart(e, toolUse)
		return
	}
	r.observeFinish(e, toolUse)
}

func (r *Runner) projectDefs(ctx context.Context, projectID string) []Definition {
	p, err := store.Projects.ByID(ctx, r.cfg.Store.Read(), projectID)
	if err != nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []Definition
	for _, d := range r.defs {
		if d.ProjectPath == p.Path {
			out = append(out, d)
		}
	}
	return out
}

func (r *Runner) observeStart(e contract.EventEnvelope, toolUse string) {
	var d contract.DataToolStarted
	_ = json.Unmarshal(e.Data, &d)
	var detail struct {
		Command string `json:"command"`
	}
	_ = json.Unmarshal(d.Detail, &detail)
	if detail.Command == "" {
		return
	}
	ctx, cancel := context.WithTimeout(r.ctx, 5*time.Second)
	defer cancel()
	def, ok := MatchObserved(detail.Command, r.projectDefs(ctx, *e.ProjectID))
	if !ok {
		return
	}
	now := r.cfg.Clock.Now()
	id := r.cfg.NewID(now)
	ms := now.UnixMilli()
	row := store.CheckRun{ID: id, ProjectID: *e.ProjectID, SessionID: e.SessionID, Trigger: contract.CheckTriggerObservedClaude, State: contract.CheckStateObserved,
		StartedAt: &ms, OutputTail: note("observed Claude running " + def.ID)}
	var env *contract.EventEnvelope
	if err := r.cfg.Store.Write(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if err := store.CheckRuns.Insert(ctx, tx, row); err != nil {
			return err
		}
		var err error
		env, err = r.addEvent(ctx, tx, row.ProjectID, contract.EventTypeCheckObserved, contract.DataCheck{State: contract.CheckStateObserved}, "")
		return err
	}); err != nil {
		r.log.Warn("checks: record observation", "err", err)
		return
	}
	r.rememberObserved(toolUse, *e.SessionID, id)
	if env != nil && r.cfg.Publisher != nil {
		r.cfg.Publisher.Publish(*env)
	}
}

func (r *Runner) rememberObserved(toolUse, sessionID, runID string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.obsMap) >= obsMapSize {
		for k := range r.obsMap {
			delete(r.obsMap, k)
			if len(r.obsMap) <= obsMapSize/2 {
				break
			}
		}
	}
	r.obsMap[obsKey(toolUse, sessionID)] = runID
}

func obsKey(toolUse, sessionID string) string {
	if toolUse == "" {
		return "session:" + sessionID
	}
	return "tool:" + toolUse
}

func (r *Runner) observeFinish(e contract.EventEnvelope, toolUse string) {
	key := obsKey(toolUse, *e.SessionID)
	r.mu.Lock()
	runID, ok := r.obsMap[key]
	if !ok && toolUse != "" { // events without a matching tool_use_id fall back to the session's latest open observation
		runID, ok = r.obsMap["session:"+*e.SessionID]
		key = "session:" + *e.SessionID
	}
	if ok {
		delete(r.obsMap, key)
	}
	r.mu.Unlock()
	if !ok {
		return
	}
	outcome := "ok"
	if e.Type == contract.EventTypeToolFailed {
		outcome = "failed (exit code unverified)"
	}
	ctx, cancel := context.WithTimeout(r.ctx, 5*time.Second)
	defer cancel()
	var env *contract.EventEnvelope
	if err := r.cfg.Store.Write(ctx, func(ctx context.Context, tx *sql.Tx) error {
		run, err := store.CheckRuns.Get(ctx, tx, runID)
		if err != nil || run.State != contract.CheckStateObserved || run.FinishedAt != nil {
			return err
		}
		fin := r.cfg.Clock.Now().UnixMilli()
		tail := ""
		if run.OutputTail != nil {
			tail = *run.OutputTail
		}
		tail += ": " + outcome
		run.FinishedAt, run.OutputTail = &fin, &tail
		if err := store.CheckRuns.Update(ctx, tx, run); err != nil {
			return err
		}
		env, err = r.addEvent(ctx, tx, run.ProjectID, contract.EventTypeCheckObserved, contract.DataCheck{State: contract.CheckStateObserved}, "")
		return err
	}); err != nil {
		r.log.Warn("checks: finish observation", "err", err)
		return
	}
	if env != nil && r.cfg.Publisher != nil {
		r.cfg.Publisher.Publish(*env)
	}
}
