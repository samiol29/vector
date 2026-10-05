package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/samiol29/vector/internal/contract"
)

// ---------------------------------------------------------------- daemon_runs

// DaemonRun is one daemon process lifetime; a row without CleanShutdownAt means the daemon crashed (§6.4).
type DaemonRun struct {
	ID                string
	Version           string
	StartedAt         int64
	CleanShutdownAt   *int64
	CrashDetectedAt   *int64
	ClaudeCodeVersion *string
}

type daemonRuns struct{}

// DaemonRuns is the daemon_runs repository.
var DaemonRuns daemonRuns

func (daemonRuns) Start(ctx context.Context, q Querier, r DaemonRun) error {
	_, err := q.ExecContext(ctx, `INSERT INTO daemon_runs(id,version,started_at,claude_code_version) VALUES(?,?,?,?)`, r.ID, r.Version, r.StartedAt, nstr(r.ClaudeCodeVersion))
	return err
}

func (daemonRuns) MarkCleanShutdown(ctx context.Context, q Querier, id string, at int64) error {
	_, err := q.ExecContext(ctx, `UPDATE daemon_runs SET clean_shutdown_at=? WHERE id=?`, at, id)
	return err
}

func (daemonRuns) MarkCrash(ctx context.Context, q Querier, id string, at int64) error {
	_, err := q.ExecContext(ctx, `UPDATE daemon_runs SET crash_detected_at=? WHERE id=?`, at, id)
	return err
}

// Latest returns the most recently started run other than excludeID (the previous process), or ErrNotFound.
func (daemonRuns) Previous(ctx context.Context, q Querier, excludeID string) (DaemonRun, error) {
	var r DaemonRun
	var clean, crash sql.NullInt64
	var cv sql.NullString
	err := q.QueryRowContext(ctx, `SELECT id,version,started_at,clean_shutdown_at,crash_detected_at,claude_code_version FROM daemon_runs WHERE id<>? ORDER BY started_at DESC, id DESC LIMIT 1`, excludeID).
		Scan(&r.ID, &r.Version, &r.StartedAt, &clean, &crash, &cv)
	if errors.Is(err, sql.ErrNoRows) {
		return r, ErrNotFound
	}
	r.CleanShutdownAt, r.CrashDetectedAt, r.ClaudeCodeVersion = pint(clean), pint(crash), pstr(cv)
	return r, err
}

// ---------------------------------------------------------------- repositories

// Repository is a git repository (worktrees of one repo share GitCommonDir).
type Repository struct {
	ID                string
	RootPath          string
	GitCommonDir      *string
	RemoteURLRedacted *string
	DefaultBranch     *string
	FirstSeenAt       int64
	LastSeenAt        int64
}

type repositories struct{}

// Repositories is the repositories repository.
var Repositories repositories

const repoCols = `id,root_path,git_common_dir,remote_url_redacted,default_branch,first_seen_at,last_seen_at`

func scanRepo(s interface{ Scan(...any) error }) (Repository, error) {
	var r Repository
	var gc, ru, db sql.NullString
	err := s.Scan(&r.ID, &r.RootPath, &gc, &ru, &db, &r.FirstSeenAt, &r.LastSeenAt)
	r.GitCommonDir, r.RemoteURLRedacted, r.DefaultBranch = pstr(gc), pstr(ru), pstr(db)
	return r, err
}

// Upsert inserts the repository or refreshes the mutable columns of the row with the same root_path and
// returns the stored row (so callers get the canonical id).
func (repositories) Upsert(ctx context.Context, q Querier, r Repository) (Repository, error) {
	_, err := q.ExecContext(ctx, `INSERT INTO repositories(`+repoCols+`) VALUES(?,?,?,?,?,?,?)
		ON CONFLICT(root_path) DO UPDATE SET git_common_dir=excluded.git_common_dir, remote_url_redacted=excluded.remote_url_redacted,
		default_branch=COALESCE(excluded.default_branch, repositories.default_branch), last_seen_at=excluded.last_seen_at`,
		r.ID, r.RootPath, nstr(r.GitCommonDir), nstr(r.RemoteURLRedacted), nstr(r.DefaultBranch), r.FirstSeenAt, r.LastSeenAt)
	if err != nil {
		return Repository{}, err
	}
	return Repositories.ByRoot(ctx, q, r.RootPath)
}

func (repositories) ByRoot(ctx context.Context, q Querier, root string) (Repository, error) {
	r, err := scanRepo(q.QueryRowContext(ctx, `SELECT `+repoCols+` FROM repositories WHERE root_path=?`, root))
	if errors.Is(err, sql.ErrNoRows) {
		return r, ErrNotFound
	}
	return r, err
}

func (repositories) ByID(ctx context.Context, q Querier, id string) (Repository, error) {
	r, err := scanRepo(q.QueryRowContext(ctx, `SELECT `+repoCols+` FROM repositories WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return r, ErrNotFound
	}
	return r, err
}

func (repositories) List(ctx context.Context, q Querier) ([]Repository, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+repoCols+` FROM repositories ORDER BY root_path`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []Repository
	for rows.Next() {
		r, err := scanRepo(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ---------------------------------------------------------------- projects

// Project is a directory (git or not) that sessions run in.
type Project struct {
	ID             string
	Name           string
	RepositoryID   *string
	Path           string
	Pinned         bool
	PRTracking     bool
	ApprovalPolicy contract.ApprovalPolicy
	CreatedAt      int64
	UpdatedAt      int64
}

type projects struct{}

// Projects is the projects repository.
var Projects projects

const projCols = `id,name,repository_id,path,pinned,pr_tracking,approval_policy,created_at,updated_at`

func scanProject(s interface{ Scan(...any) error }) (Project, error) {
	var p Project
	var repo sql.NullString
	var pinned, pr int
	var policy string
	err := s.Scan(&p.ID, &p.Name, &repo, &p.Path, &pinned, &pr, &policy, &p.CreatedAt, &p.UpdatedAt)
	p.RepositoryID, p.Pinned, p.PRTracking, p.ApprovalPolicy = pstr(repo), pinned != 0, pr != 0, contract.ApprovalPolicy(policy)
	return p, err
}

// Upsert inserts the project or, for an existing path, updates name and repository link only: user-set
// settings (pinned, pr_tracking, approval_policy) are never overwritten here.
func (projects) Upsert(ctx context.Context, q Querier, p Project) (Project, error) {
	if p.ApprovalPolicy == "" {
		p.ApprovalPolicy = contract.ApprovalPolicyRemoteAllowed
	}
	_, err := q.ExecContext(ctx, `INSERT INTO projects(`+projCols+`) VALUES(?,?,?,?,?,?,?,?,?)
		ON CONFLICT(path) DO UPDATE SET name=excluded.name, repository_id=COALESCE(excluded.repository_id, projects.repository_id), updated_at=excluded.updated_at`,
		p.ID, p.Name, nstr(p.RepositoryID), p.Path, b2i(p.Pinned), b2i(p.PRTracking), string(p.ApprovalPolicy), p.CreatedAt, p.UpdatedAt)
	if err != nil {
		return Project{}, err
	}
	return Projects.ByPath(ctx, q, p.Path)
}

func (projects) ByPath(ctx context.Context, q Querier, path string) (Project, error) {
	p, err := scanProject(q.QueryRowContext(ctx, `SELECT `+projCols+` FROM projects WHERE path=?`, path))
	if errors.Is(err, sql.ErrNoRows) {
		return p, ErrNotFound
	}
	return p, err
}

func (projects) ByID(ctx context.Context, q Querier, id string) (Project, error) {
	p, err := scanProject(q.QueryRowContext(ctx, `SELECT `+projCols+` FROM projects WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return p, ErrNotFound
	}
	return p, err
}

func (projects) List(ctx context.Context, q Querier) ([]Project, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+projCols+` FROM projects ORDER BY pinned DESC, name COLLATE NOCASE, id`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []Project
	for rows.Next() {
		p, err := scanProject(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// ProjectSettings is a partial update of the user-controlled project settings.
type ProjectSettings struct {
	Pinned         *bool
	PRTracking     *bool
	ApprovalPolicy *contract.ApprovalPolicy
}

// UpdateSettings applies the non-nil fields.
func (projects) UpdateSettings(ctx context.Context, q Querier, id string, s ProjectSettings, now int64) error {
	var sets []string
	var args []any
	if s.Pinned != nil {
		sets, args = append(sets, "pinned=?"), append(args, b2i(*s.Pinned))
	}
	if s.PRTracking != nil {
		sets, args = append(sets, "pr_tracking=?"), append(args, b2i(*s.PRTracking))
	}
	if s.ApprovalPolicy != nil {
		sets, args = append(sets, "approval_policy=?"), append(args, string(*s.ApprovalPolicy))
	}
	if len(sets) == 0 {
		return nil
	}
	args = append(args, now, id)
	res, err := q.ExecContext(ctx, `UPDATE projects SET `+strings.Join(sets, ",")+`, updated_at=? WHERE id=?`, args...)
	return mustAffect(res, err)
}

// SetAllApprovalPolicy is used by `vector lockdown`: every project becomes native_only (§11.2).
func (projects) SetAllApprovalPolicy(ctx context.Context, q Querier, policy contract.ApprovalPolicy, now int64) (int64, error) {
	res, err := q.ExecContext(ctx, `UPDATE projects SET approval_policy=?, updated_at=?`, string(policy), now)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func mustAffect(res sql.Result, err error) error {
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// ---------------------------------------------------------------- sessions

// Session is one Claude Code conversation (§6.1).
type Session struct {
	ID                       string
	ClaudeSessionID          string
	ProjectID                *string
	CWD                      *string
	TranscriptPath           *string
	Title                    *string
	Model                    *string
	Status                   contract.SessionStatus
	StatusReason             *string
	PermissionMode           *contract.PermissionMode
	PermissionModeObservedAt *int64
	PID                      *int64
	PIDStartUS               *int64
	Contended                bool
	BridgeSessionID          *string
	StartSource              *string
	PredecessorSessionID     *string
	EndReason                *string
	CurrentActivity          *string
	StartedAt                int64
	LastEventAt              int64
	EndedAt                  *int64
	DiscoveredVia            string
}

type sessions struct{}

// Sessions is the sessions repository.
var Sessions sessions

const sessCols = `id,claude_session_id,project_id,cwd,transcript_path,title,model,status,status_reason,permission_mode,permission_mode_observed_at,
 pid,pid_start_us,contended,bridge_session_id,start_source,predecessor_session_id,end_reason,current_activity,started_at,last_event_at,ended_at,discovered_via`

func scanSession(s interface{ Scan(...any) error }) (Session, error) {
	var r Session
	var project, cwd, tp, title, model, reason, mode, bridge, src, pred, endr, act sql.NullString
	var modeAt, pid, pidStart, ended sql.NullInt64
	var status string
	var contended int
	err := s.Scan(&r.ID, &r.ClaudeSessionID, &project, &cwd, &tp, &title, &model, &status, &reason, &mode, &modeAt, &pid, &pidStart, &contended,
		&bridge, &src, &pred, &endr, &act, &r.StartedAt, &r.LastEventAt, &ended, &r.DiscoveredVia)
	r.ProjectID, r.CWD, r.TranscriptPath, r.Title, r.Model = pstr(project), pstr(cwd), pstr(tp), pstr(title), pstr(model)
	r.Status, r.StatusReason = contract.SessionStatus(status), pstr(reason)
	if mode.Valid {
		m := contract.PermissionMode(mode.String)
		r.PermissionMode = &m
	}
	r.PermissionModeObservedAt, r.PID, r.PIDStartUS, r.Contended = pint(modeAt), pint(pid), pint(pidStart), contended != 0
	r.BridgeSessionID, r.StartSource, r.PredecessorSessionID, r.EndReason, r.CurrentActivity = pstr(bridge), pstr(src), pstr(pred), pstr(endr), pstr(act)
	r.EndedAt = pint(ended)
	return r, err
}

func sessionArgs(r Session) []any {
	var mode any
	if r.PermissionMode != nil {
		mode = string(*r.PermissionMode)
	}
	if r.DiscoveredVia == "" {
		r.DiscoveredVia = "hook"
	}
	return []any{r.ID, r.ClaudeSessionID, nstr(r.ProjectID), nstr(r.CWD), nstr(r.TranscriptPath), nstr(r.Title), nstr(r.Model), string(r.Status), nstr(r.StatusReason),
		mode, nint(r.PermissionModeObservedAt), nint(r.PID), nint(r.PIDStartUS), b2i(r.Contended), nstr(r.BridgeSessionID), nstr(r.StartSource),
		nstr(r.PredecessorSessionID), nstr(r.EndReason), nstr(r.CurrentActivity), r.StartedAt, r.LastEventAt, nint(r.EndedAt), r.DiscoveredVia}
}

func (sessions) Insert(ctx context.Context, q Querier, r Session) error {
	_, err := q.ExecContext(ctx, `INSERT INTO sessions(`+sessCols+`) VALUES(`+placeholders(23)+`)`, sessionArgs(r)...)
	return err
}

// Update writes every mutable column of r (callers read-modify-write inside one writer job; the writer is
// single, so there is no concurrent writer to lose updates to).
func (sessions) Update(ctx context.Context, q Querier, r Session) error {
	var mode any
	if r.PermissionMode != nil {
		mode = string(*r.PermissionMode)
	}
	res, err := q.ExecContext(ctx, `UPDATE sessions SET project_id=?,cwd=?,transcript_path=?,title=?,model=?,status=?,status_reason=?,permission_mode=?,
		permission_mode_observed_at=?,pid=?,pid_start_us=?,contended=?,bridge_session_id=?,start_source=?,predecessor_session_id=?,end_reason=?,
		current_activity=?,last_event_at=?,ended_at=? WHERE id=?`,
		nstr(r.ProjectID), nstr(r.CWD), nstr(r.TranscriptPath), nstr(r.Title), nstr(r.Model), string(r.Status), nstr(r.StatusReason), mode,
		nint(r.PermissionModeObservedAt), nint(r.PID), nint(r.PIDStartUS), b2i(r.Contended), nstr(r.BridgeSessionID), nstr(r.StartSource),
		nstr(r.PredecessorSessionID), nstr(r.EndReason), nstr(r.CurrentActivity), r.LastEventAt, nint(r.EndedAt), r.ID)
	return mustAffect(res, err)
}

func (sessions) ByID(ctx context.Context, q Querier, id string) (Session, error) {
	r, err := scanSession(q.QueryRowContext(ctx, `SELECT `+sessCols+` FROM sessions WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return r, ErrNotFound
	}
	return r, err
}

func (sessions) ByClaudeID(ctx context.Context, q Querier, claudeID string) (Session, error) {
	r, err := scanSession(q.QueryRowContext(ctx, `SELECT `+sessCols+` FROM sessions WHERE claude_session_id=?`, claudeID))
	if errors.Is(err, sql.ErrNoRows) {
		return r, ErrNotFound
	}
	return r, err
}

// SessionFilter selects sessions for lists. Pagination is keyset on (last_event_at DESC, id DESC).
type SessionFilter struct {
	Statuses  []contract.SessionStatus
	ProjectID string
	// Cursor is the "<last_event_at>:<id>" of the last row of the previous page.
	CursorAt *int64
	CursorID string
	Limit    int
}

func (sessions) List(ctx context.Context, q Querier, f SessionFilter) ([]Session, error) {
	var where []string
	var args []any
	if len(f.Statuses) > 0 {
		where = append(where, "status IN ("+placeholders(len(f.Statuses))+")")
		for _, s := range f.Statuses {
			args = append(args, string(s))
		}
	}
	if f.ProjectID != "" {
		where = append(where, "project_id=?")
		args = append(args, f.ProjectID)
	}
	if f.CursorAt != nil {
		where = append(where, "(last_event_at < ? OR (last_event_at = ? AND id < ?))")
		args = append(args, *f.CursorAt, *f.CursorAt, f.CursorID)
	}
	query := `SELECT ` + sessCols + ` FROM sessions`
	if len(where) > 0 {
		query += ` WHERE ` + strings.Join(where, " AND ")
	}
	limit := f.Limit
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	query += fmt.Sprintf(` ORDER BY last_event_at DESC, id DESC LIMIT %d`, limit)
	return querySessions(ctx, q, query, args...)
}

func querySessions(ctx context.Context, q Querier, query string, args ...any) ([]Session, error) {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []Session
	for rows.Next() {
		r, err := scanSession(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// NotEnded returns every session whose status is not 'ended' (liveness sweep, snapshot).
func (sessions) NotEnded(ctx context.Context, q Querier) ([]Session, error) {
	return querySessions(ctx, q, `SELECT `+sessCols+` FROM sessions WHERE status<>'ended' ORDER BY last_event_at DESC, id DESC`)
}

// EndedSince returns ended sessions that ended at or after sinceMs (snapshot: "ended last 24 h").
func (sessions) EndedSince(ctx context.Context, q Querier, sinceMs int64) ([]Session, error) {
	return querySessions(ctx, q, `SELECT `+sessCols+` FROM sessions WHERE status='ended' AND ended_at>=? ORDER BY ended_at DESC, id DESC`, sinceMs)
}

// ByProcess returns sessions bound to the process (pid, start time) (lineage: the last session seen on it).
func (sessions) ByProcess(ctx context.Context, q Querier, pid, startUS int64) ([]Session, error) {
	return querySessions(ctx, q, `SELECT `+sessCols+` FROM sessions WHERE pid=? AND pid_start_us=? ORDER BY last_event_at DESC, id DESC`, pid, startUS)
}

// CountByStatus returns session counts keyed by status.
func (sessions) CountByStatus(ctx context.Context, q Querier) (map[contract.SessionStatus]int, error) {
	rows, err := q.QueryContext(ctx, `SELECT status, count(*) FROM sessions GROUP BY status`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := map[contract.SessionStatus]int{}
	for rows.Next() {
		var s string
		var n int
		if err := rows.Scan(&s, &n); err != nil {
			return nil, err
		}
		out[contract.SessionStatus(s)] = n
	}
	return out, rows.Err()
}

// ---------------------------------------------------------------- subagents

// Subagent is one subagent run inside a session.
type Subagent struct {
	ID        string
	SessionID string
	AgentID   string
	AgentType *string
	StartedAt int64
	EndedAt   *int64
	Status    contract.SubagentStatus
}

type subagents struct{}

// Subagents is the subagents repository.
var Subagents subagents

func (subagents) Start(ctx context.Context, q Querier, s Subagent) error {
	_, err := q.ExecContext(ctx, `INSERT INTO subagents(id,session_id,agent_id,agent_type,started_at,status) VALUES(?,?,?,?,?,'running')
		ON CONFLICT(session_id,agent_id) DO NOTHING`, s.ID, s.SessionID, s.AgentID, nstr(s.AgentType), s.StartedAt)
	return err
}

// Stop marks a running subagent completed; it reports false when no matching running subagent exists
// (the SubagentStop had no SubagentStart: the adapter filters those, this is the safety net).
func (subagents) Stop(ctx context.Context, q Querier, sessionID, agentID string, at int64) (bool, error) {
	res, err := q.ExecContext(ctx, `UPDATE subagents SET status='completed', ended_at=? WHERE session_id=? AND agent_id=? AND status='running'`, at, sessionID, agentID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// IsRunning reports whether (session, agent) has a running subagent (the adapter's internal-SubagentStop filter).
func (subagents) IsRunning(ctx context.Context, q Querier, sessionID, agentID string) (bool, error) {
	var n int
	err := q.QueryRowContext(ctx, `SELECT count(*) FROM subagents WHERE session_id=? AND agent_id=? AND status='running'`, sessionID, agentID).Scan(&n)
	return n > 0, err
}

// MarkPartial flags still-running subagents of a session as partial (SubagentStart without a Stop, §2.4 U6).
func (subagents) MarkPartial(ctx context.Context, q Querier, sessionID string, at int64) (int64, error) {
	res, err := q.ExecContext(ctx, `UPDATE subagents SET status='partial', ended_at=? WHERE session_id=? AND status='running'`, at, sessionID)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (subagents) BySession(ctx context.Context, q Querier, sessionID string) ([]Subagent, error) {
	rows, err := q.QueryContext(ctx, `SELECT id,session_id,agent_id,agent_type,started_at,ended_at,status FROM subagents WHERE session_id=? ORDER BY started_at, id`, sessionID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []Subagent
	for rows.Next() {
		var s Subagent
		var at sql.NullString
		var ended sql.NullInt64
		var st string
		if err := rows.Scan(&s.ID, &s.SessionID, &s.AgentID, &at, &s.StartedAt, &ended, &st); err != nil {
			return nil, err
		}
		s.AgentType, s.EndedAt, s.Status = pstr(at), pint(ended), contract.SubagentStatus(st)
		out = append(out, s)
	}
	return out, rows.Err()
}

// ---------------------------------------------------------------- permission_mode_observations

// ModeObservation records the permission mode a hook event carried.
type ModeObservation struct {
	ID         string
	SessionID  string
	Mode       string
	ObservedAt int64
	ViaEvent   string
	Changed    bool
}

type modeObs struct{}

// ModeObservations is the permission_mode_observations repository.
var ModeObservations modeObs

func (modeObs) Insert(ctx context.Context, q Querier, o ModeObservation) error {
	_, err := q.ExecContext(ctx, `INSERT INTO permission_mode_observations(id,session_id,mode,observed_at,via_event,changed) VALUES(?,?,?,?,?,?)`,
		o.ID, o.SessionID, o.Mode, o.ObservedAt, o.ViaEvent, b2i(o.Changed))
	return err
}

// Recent returns the newest n observations, newest first (§10.2 "last 20").
func (modeObs) Recent(ctx context.Context, q Querier, sessionID string, n int) ([]ModeObservation, error) {
	rows, err := q.QueryContext(ctx, `SELECT id,session_id,mode,observed_at,via_event,changed FROM permission_mode_observations WHERE session_id=? ORDER BY observed_at DESC, id DESC LIMIT ?`, sessionID, n)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []ModeObservation
	for rows.Next() {
		var o ModeObservation
		var ch int
		if err := rows.Scan(&o.ID, &o.SessionID, &o.Mode, &o.ObservedAt, &o.ViaEvent, &ch); err != nil {
			return nil, err
		}
		o.Changed = ch != 0
		out = append(out, o)
	}
	return out, rows.Err()
}

// IsRunningByClaude is IsRunning keyed by the Claude session id (what the adapter knows).
func (subagents) IsRunningByClaude(ctx context.Context, q Querier, claudeSessionID, agentID string) (bool, error) {
	var n int
	err := q.QueryRowContext(ctx, `SELECT count(*) FROM subagents a JOIN sessions s ON s.id=a.session_id
		WHERE s.claude_session_id=? AND a.agent_id=? AND a.status='running'`, claudeSessionID, agentID).Scan(&n)
	return n > 0, err
}

// SetBridgeForProcess writes the latched Remote Control id onto every non-ended session bound to the
// process; a nil id clears it (process ended or changed, §6.1).
func (sessions) SetBridgeForProcess(ctx context.Context, q Querier, pid, startUS int64, bridge *string) (int64, error) {
	res, err := q.ExecContext(ctx, `UPDATE sessions SET bridge_session_id=? WHERE pid=? AND pid_start_us=? AND status<>'ended'`, nstr(bridge), pid, startUS)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// BridgeForProcess returns the latched id of any session bound to the process (restoring the in-memory latch
// after a daemon restart), or "".
func (sessions) BridgeForProcess(ctx context.Context, q Querier, pid, startUS int64) (string, error) {
	var b sql.NullString
	err := q.QueryRowContext(ctx, `SELECT bridge_session_id FROM sessions WHERE pid=? AND pid_start_us=? AND bridge_session_id IS NOT NULL ORDER BY last_event_at DESC LIMIT 1`, pid, startUS).Scan(&b)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return b.String, err
}

// ExistsClaudeIDs returns which of the given Claude session ids already exist (transcript backfill).
func (sessions) ExistsClaudeIDs(ctx context.Context, q Querier, ids []string) (map[string]bool, error) {
	out := map[string]bool{}
	for start := 0; start < len(ids); start += 500 {
		end := min(start+500, len(ids))
		chunk := ids[start:end]
		args := make([]any, len(chunk))
		for i, id := range chunk {
			args[i] = id
		}
		rows, err := q.QueryContext(ctx, `SELECT claude_session_id FROM sessions WHERE claude_session_id IN (`+placeholders(len(chunk))+`)`, args...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				_ = rows.Close()
				return nil, err
			}
			out[id] = true
		}
		_ = rows.Close()
	}
	return out, nil
}
