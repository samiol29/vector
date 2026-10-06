package store

import (
	"context"
	"database/sql"
	"errors"

	"github.com/samiol29/vector/internal/contract"
)

// ---------------------------------------------------------------- git_states

// GitState is the latest collected git state of a repository (§12.1).
type GitState struct {
	RepositoryID  string
	Branch        *string
	HeadOID       *string
	Upstream      *string
	Ahead         *int
	Behind        *int
	Staged        int
	Unstaged      int
	Untracked     int
	Conflicted    int
	ChangedFiles  string // JSON [{path,xy}], capped at 200 by the collector
	RecentCommits string // JSON [{oid,subject,at}], capped at 10
	Operation     *string
	PR            *string // JSON, nil unless PR tracking is on
	CollectedAt   int64
	Error         *string
}

type gitStates struct{}

// GitStates is the git_states repository (one row per repository).
var GitStates gitStates

const gitCols = `repository_id,branch,head_oid,upstream,ahead,behind,staged,unstaged,untracked,conflicted,changed_files,recent_commits,operation,pr,collected_at,error`

func (gitStates) Upsert(ctx context.Context, q Querier, g GitState) error {
	if g.ChangedFiles == "" {
		g.ChangedFiles = "[]"
	}
	if g.RecentCommits == "" {
		g.RecentCommits = "[]"
	}
	_, err := q.ExecContext(ctx, `INSERT INTO git_states(`+gitCols+`) VALUES(`+placeholders(16)+`)
		ON CONFLICT(repository_id) DO UPDATE SET branch=excluded.branch, head_oid=excluded.head_oid, upstream=excluded.upstream, ahead=excluded.ahead,
		behind=excluded.behind, staged=excluded.staged, unstaged=excluded.unstaged, untracked=excluded.untracked, conflicted=excluded.conflicted,
		changed_files=excluded.changed_files, recent_commits=excluded.recent_commits, operation=excluded.operation,
		pr=COALESCE(excluded.pr, git_states.pr), collected_at=excluded.collected_at, error=excluded.error`,
		g.RepositoryID, nstr(g.Branch), nstr(g.HeadOID), nstr(g.Upstream), nintI(g.Ahead), nintI(g.Behind), g.Staged, g.Unstaged, g.Untracked, g.Conflicted,
		g.ChangedFiles, g.RecentCommits, nstr(g.Operation), nstr(g.PR), g.CollectedAt, nstr(g.Error))
	return err
}

func (gitStates) ByRepository(ctx context.Context, q Querier, repoID string) (GitState, error) {
	var g GitState
	var branch, head, up, op, pr, errS sql.NullString
	var ahead, behind sql.NullInt64
	err := q.QueryRowContext(ctx, `SELECT `+gitCols+` FROM git_states WHERE repository_id=?`, repoID).Scan(&g.RepositoryID, &branch, &head, &up, &ahead, &behind,
		&g.Staged, &g.Unstaged, &g.Untracked, &g.Conflicted, &g.ChangedFiles, &g.RecentCommits, &op, &pr, &g.CollectedAt, &errS)
	if errors.Is(err, sql.ErrNoRows) {
		return g, ErrNotFound
	}
	g.Branch, g.HeadOID, g.Upstream, g.Ahead, g.Behind, g.Operation, g.PR, g.Error = pstr(branch), pstr(head), pstr(up), pintI(ahead), pintI(behind), pstr(op), pstr(pr), pstr(errS)
	return g, err
}

// ---------------------------------------------------------------- check_definitions

// CheckDefinition mirrors a [[project.check]] entry from the Mac-side config (§12.2).
type CheckDefinition struct {
	ID            string // "<project>/<name>"
	ProjectID     string
	Name          string
	Kind          contract.CheckKind
	ArgvJSON      string // JSON array; executed directly, never through a shell
	TimeoutS      int
	RemoteTrigger bool
	ConfigHash    string
}

type checkDefs struct{}

// CheckDefinitions is the check_definitions repository.
var CheckDefinitions checkDefs

const cdCols = `id,project_id,name,kind,argv,timeout_s,remote_trigger,config_hash`

func scanCheckDef(s interface{ Scan(...any) error }) (CheckDefinition, error) {
	var c CheckDefinition
	var kind string
	var rt int
	err := s.Scan(&c.ID, &c.ProjectID, &c.Name, &kind, &c.ArgvJSON, &c.TimeoutS, &rt, &c.ConfigHash)
	c.Kind, c.RemoteTrigger = contract.CheckKind(kind), rt != 0
	return c, err
}

// Replace mirrors the configured definitions: rows not present in defs are deleted (unless a check run
// references them, in which case they are kept so history stays attributable), the rest are upserted.
func (checkDefs) Replace(ctx context.Context, q Querier, defs []CheckDefinition) error {
	keep := map[string]bool{}
	for _, d := range defs {
		keep[d.ID] = true
		_, err := q.ExecContext(ctx, `INSERT INTO check_definitions(`+cdCols+`) VALUES(?,?,?,?,?,?,?,?)
			ON CONFLICT(id) DO UPDATE SET project_id=excluded.project_id, name=excluded.name, kind=excluded.kind, argv=excluded.argv,
			timeout_s=excluded.timeout_s, remote_trigger=excluded.remote_trigger, config_hash=excluded.config_hash`,
			d.ID, d.ProjectID, d.Name, string(d.Kind), d.ArgvJSON, d.TimeoutS, b2i(d.RemoteTrigger), d.ConfigHash)
		if err != nil {
			return err
		}
	}
	existing, err := CheckDefinitions.All(ctx, q)
	if err != nil {
		return err
	}
	for _, e := range existing {
		if keep[e.ID] {
			continue
		}
		if _, err := q.ExecContext(ctx, `DELETE FROM check_definitions WHERE id=? AND NOT EXISTS (SELECT 1 FROM check_runs WHERE check_id=?)`, e.ID, e.ID); err != nil {
			return err
		}
		// a definition that must stay for its history is no longer configured: it must not look triggerable
		if _, err := q.ExecContext(ctx, `UPDATE check_definitions SET remote_trigger=0 WHERE id=?`, e.ID); err != nil {
			return err
		}
	}
	return nil
}

func (checkDefs) Get(ctx context.Context, q Querier, id string) (CheckDefinition, error) {
	c, err := scanCheckDef(q.QueryRowContext(ctx, `SELECT `+cdCols+` FROM check_definitions WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return c, ErrNotFound
	}
	return c, err
}

func (checkDefs) All(ctx context.Context, q Querier) ([]CheckDefinition, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+cdCols+` FROM check_definitions ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []CheckDefinition
	for rows.Next() {
		c, err := scanCheckDef(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (checkDefs) ByProject(ctx context.Context, q Querier, projectID string) ([]CheckDefinition, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+cdCols+` FROM check_definitions WHERE project_id=? ORDER BY name`, projectID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []CheckDefinition
	for rows.Next() {
		c, err := scanCheckDef(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// ---------------------------------------------------------------- check_runs

// CheckRun is one execution (or passive observation) of a check.
type CheckRun struct {
	ID         string
	CheckID    *string
	ProjectID  string
	SessionID  *string
	Trigger    contract.CheckTrigger
	State      contract.CheckState
	ExitCode   *int
	StartedAt  *int64
	FinishedAt *int64
	OutputTail *string // last 8 KiB, redacted
	HeadOID    *string
	Dirty      *bool
}

type checkRuns struct{}

// CheckRuns is the check_runs repository.
var CheckRuns checkRuns

const crCols = `id,check_id,project_id,session_id,trigger,state,exit_code,started_at,finished_at,output_tail,head_oid,dirty`

func scanCheckRun(s interface{ Scan(...any) error }) (CheckRun, error) {
	var r CheckRun
	var check, session, tail, head sql.NullString
	var exit, started, finished, dirty sql.NullInt64
	var trig, state string
	err := s.Scan(&r.ID, &check, &r.ProjectID, &session, &trig, &state, &exit, &started, &finished, &tail, &head, &dirty)
	r.CheckID, r.SessionID, r.OutputTail, r.HeadOID = pstr(check), pstr(session), pstr(tail), pstr(head)
	r.Trigger, r.State, r.ExitCode, r.StartedAt, r.FinishedAt = contract.CheckTrigger(trig), contract.CheckState(state), pintI(exit), pint(started), pint(finished)
	if dirty.Valid {
		d := dirty.Int64 != 0
		r.Dirty = &d
	}
	return r, err
}

func (checkRuns) Insert(ctx context.Context, q Querier, r CheckRun) error {
	var dirty any
	if r.Dirty != nil {
		dirty = b2i(*r.Dirty)
	}
	_, err := q.ExecContext(ctx, `INSERT INTO check_runs(`+crCols+`) VALUES(`+placeholders(12)+`)`, r.ID, nstr(r.CheckID), r.ProjectID, nstr(r.SessionID),
		string(r.Trigger), string(r.State), nintI(r.ExitCode), nint(r.StartedAt), nint(r.FinishedAt), nstr(r.OutputTail), nstr(r.HeadOID), dirty)
	return err
}

// Update writes the mutable result columns of a run.
func (checkRuns) Update(ctx context.Context, q Querier, r CheckRun) error {
	var dirty any
	if r.Dirty != nil {
		dirty = b2i(*r.Dirty)
	}
	res, err := q.ExecContext(ctx, `UPDATE check_runs SET state=?, exit_code=?, started_at=?, finished_at=?, output_tail=?, head_oid=?, dirty=? WHERE id=?`,
		string(r.State), nintI(r.ExitCode), nint(r.StartedAt), nint(r.FinishedAt), nstr(r.OutputTail), nstr(r.HeadOID), dirty, r.ID)
	return mustAffect(res, err)
}

func (checkRuns) Get(ctx context.Context, q Querier, id string) (CheckRun, error) {
	r, err := scanCheckRun(q.QueryRowContext(ctx, `SELECT `+crCols+` FROM check_runs WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return r, ErrNotFound
	}
	return r, err
}

func queryRuns(ctx context.Context, q Querier, query string, args ...any) ([]CheckRun, error) {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []CheckRun
	for rows.Next() {
		r, err := scanCheckRun(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ByCheck returns a check's history, newest first.
func (checkRuns) ByCheck(ctx context.Context, q Querier, checkID string, limit int) ([]CheckRun, error) {
	return queryRuns(ctx, q, `SELECT `+crCols+` FROM check_runs WHERE check_id=? ORDER BY COALESCE(started_at, finished_at, 0) DESC, id DESC LIMIT ?`, checkID, limit)
}

// LatestPerCheck returns the newest run of each check of a project, plus the newest observed run per
// project (observed runs have no check_id and never override a real run, §12.2).
func (checkRuns) LatestPerCheck(ctx context.Context, q Querier, projectID string) ([]CheckRun, error) {
	return queryRuns(ctx, q, `SELECT `+crCols+` FROM check_runs r WHERE project_id=? AND check_id IS NOT NULL
		AND id=(SELECT id FROM check_runs r2 WHERE r2.check_id=r.check_id ORDER BY COALESCE(r2.started_at, r2.finished_at, 0) DESC, r2.id DESC LIMIT 1)
		ORDER BY check_id`, projectID)
}

// Active returns queued/running runs of a project (one run per project at a time, §12.2).
func (checkRuns) Active(ctx context.Context, q Querier, projectID string) ([]CheckRun, error) {
	return queryRuns(ctx, q, `SELECT `+crCols+` FROM check_runs WHERE project_id=? AND state IN ('queued','running') ORDER BY id`, projectID)
}

// FailInterrupted marks runs left queued/running by a previous daemon as cancelled (restart recovery).
func (checkRuns) FailInterrupted(ctx context.Context, q Querier, at int64) (int64, error) {
	res, err := q.ExecContext(ctx, `UPDATE check_runs SET state='cancelled', finished_at=? WHERE state IN ('queued','running') AND trigger<>'observed_claude'`, at)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// Prune deletes runs older than beforeMs that are not among the newest keepPerCheck of their check
// (§8 retention: 90 days or last 200 per check). Observed runs (no check) follow the age rule only.
func (checkRuns) Prune(ctx context.Context, q Querier, beforeMs int64, keepPerCheck, batch int) (int64, error) {
	res, err := q.ExecContext(ctx, `DELETE FROM check_runs WHERE id IN (
		SELECT id FROM check_runs r WHERE COALESCE(started_at, finished_at, 0) < ?
		AND state NOT IN ('queued','running')
		AND (check_id IS NULL OR (SELECT count(*) FROM check_runs r2 WHERE r2.check_id=r.check_id
		     AND (COALESCE(r2.started_at, r2.finished_at, 0) > COALESCE(r.started_at, r.finished_at, 0)
		          OR (COALESCE(r2.started_at, r2.finished_at, 0) = COALESCE(r.started_at, r.finished_at, 0) AND r2.id > r.id))) >= ?)
		LIMIT ?)`, beforeMs, keepPerCheck, batch)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// SetError records why collection failed without touching the last good state or its collected_at, so a failure is
// visible next to how old the data is. If no state exists yet, an all-zero row carrying the error is created (the
// error, not the zeros, is what a client shows).
func (gitStates) SetError(ctx context.Context, q Querier, repoID, msg string, at int64) error {
	res, err := q.ExecContext(ctx, `UPDATE git_states SET error=? WHERE repository_id=?`, msg, repoID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n > 0 {
		return nil
	}
	_, err = q.ExecContext(ctx, `INSERT INTO git_states(repository_id,staged,unstaged,untracked,conflicted,changed_files,recent_commits,collected_at,error) VALUES(?,0,0,0,0,'[]','[]',?,?)`, repoID, at, msg)
	return err
}

// SetPR replaces the gh pull-request summary (nil clears it) and the error column's gh share is the caller's concern.
func (gitStates) SetPR(ctx context.Context, q Querier, repoID string, prJSON *string) error {
	_, err := q.ExecContext(ctx, `UPDATE git_states SET pr=? WHERE repository_id=?`, nstr(prJSON), repoID)
	return err
}

// SetErrorOnly sets or clears the error column of an existing row (a gh failure or recovery).
func (gitStates) SetErrorOnly(ctx context.Context, q Querier, repoID string, msg *string) error {
	_, err := q.ExecContext(ctx, `UPDATE git_states SET error=? WHERE repository_id=?`, nstr(msg), repoID)
	return err
}
