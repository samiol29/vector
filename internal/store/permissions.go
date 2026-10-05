package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/samiol29/vector/internal/contract"
)

// PermissionRequest is a held PermissionRequest hook (§7).
type PermissionRequest struct {
	ID            string
	SessionID     string
	AgentID       *string
	ToolName      string
	InputSummary  string // redacted display form, JSON
	InputHash     string // sha256 of the canonical raw tool_input
	ModeAtRequest *string
	Suggestions   *string // JSON
	RiskFlags     string  // JSON array, default "[]"
	State         contract.PermissionState
	ReleaseReason *contract.ReleaseReason
	HoldSeconds   int
	RequestedAt   int64
	ExpiresAt     int64
	ResolvedAt    *int64
	Outcome       *contract.PermissionOutcome
}

type permissions struct{}

// PermissionRequests is the permission_requests repository.
var PermissionRequests permissions

const permCols = `id,session_id,agent_id,tool_name,input_summary,input_hash,mode_at_request,suggestions,risk_flags,state,release_reason,hold_seconds,requested_at,expires_at,resolved_at,outcome`

func scanPerm(s interface{ Scan(...any) error }) (PermissionRequest, error) {
	var p PermissionRequest
	var agent, mode, sugg, reason, outcome sql.NullString
	var resolved sql.NullInt64
	var state string
	err := s.Scan(&p.ID, &p.SessionID, &agent, &p.ToolName, &p.InputSummary, &p.InputHash, &mode, &sugg, &p.RiskFlags, &state, &reason, &p.HoldSeconds,
		&p.RequestedAt, &p.ExpiresAt, &resolved, &outcome)
	p.AgentID, p.ModeAtRequest, p.Suggestions, p.ResolvedAt = pstr(agent), pstr(mode), pstr(sugg), pint(resolved)
	p.State = contract.PermissionState(state)
	if reason.Valid {
		r := contract.ReleaseReason(reason.String)
		p.ReleaseReason = &r
	}
	if outcome.Valid {
		o := contract.PermissionOutcome(outcome.String)
		p.Outcome = &o
	}
	return p, err
}

func (permissions) Insert(ctx context.Context, q Querier, p PermissionRequest) error {
	if p.RiskFlags == "" {
		p.RiskFlags = "[]"
	}
	var reason any
	if p.ReleaseReason != nil {
		reason = string(*p.ReleaseReason)
	}
	_, err := q.ExecContext(ctx, `INSERT INTO permission_requests(`+permCols+`) VALUES(`+placeholders(16)+`)`,
		p.ID, p.SessionID, nstr(p.AgentID), p.ToolName, p.InputSummary, p.InputHash, nstr(p.ModeAtRequest), nstr(p.Suggestions), p.RiskFlags,
		string(p.State), reason, p.HoldSeconds, p.RequestedAt, p.ExpiresAt, nint(p.ResolvedAt), nil)
	return err
}

func (permissions) Get(ctx context.Context, q Querier, id string) (PermissionRequest, error) {
	p, err := scanPerm(q.QueryRowContext(ctx, `SELECT `+permCols+` FROM permission_requests WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return p, ErrNotFound
	}
	return p, err
}

func queryPerms(ctx context.Context, q Querier, query string, args ...any) ([]PermissionRequest, error) {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []PermissionRequest
	for rows.Next() {
		p, err := scanPerm(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// Pending returns pending requests soonest-expiring first (the inbox order, §7.4).
func (permissions) Pending(ctx context.Context, q Querier) ([]PermissionRequest, error) {
	return queryPerms(ctx, q, `SELECT `+permCols+` FROM permission_requests WHERE state='pending' ORDER BY expires_at, id`)
}

// PendingBySession returns the pending requests of one session.
func (permissions) PendingBySession(ctx context.Context, q Querier, sessionID string) ([]PermissionRequest, error) {
	return queryPerms(ctx, q, `SELECT `+permCols+` FROM permission_requests WHERE state='pending' AND session_id=? ORDER BY expires_at, id`, sessionID)
}

// Recent returns requests requested at or after sinceMs, newest first.
func (permissions) Recent(ctx context.Context, q Querier, sinceMs int64, limit int) ([]PermissionRequest, error) {
	return queryPerms(ctx, q, `SELECT `+permCols+` FROM permission_requests WHERE requested_at>=? ORDER BY requested_at DESC, id DESC LIMIT ?`, sinceMs, limit)
}

// Transition moves a *pending* request to a final state in one compare-and-set statement (§7.4). It
// reports false, without error, when the request was no longer pending: the caller then answers 409.
func (permissions) Transition(ctx context.Context, q Querier, id string, to contract.PermissionState, reason *contract.ReleaseReason, at int64) (bool, error) {
	if to == contract.PermissionStatePending {
		return false, fmt.Errorf("store: cannot transition to pending")
	}
	var r any
	if reason != nil {
		r = string(*reason)
	}
	res, err := q.ExecContext(ctx, `UPDATE permission_requests SET state=?, release_reason=?, resolved_at=? WHERE id=? AND state='pending'`, string(to), r, at, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// SetOutcome records the tool outcome once; a second call is a no-op.
func (permissions) SetOutcome(ctx context.Context, q Querier, id string, o contract.PermissionOutcome) (bool, error) {
	res, err := q.ExecContext(ctx, `UPDATE permission_requests SET outcome=? WHERE id=? AND outcome IS NULL AND state<>'pending'`, string(o), id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// ReleaseAllPending releases every pending request (daemon restart, degraded mode) and returns the ids.
func (permissions) ReleaseAllPending(ctx context.Context, q Querier, reason contract.ReleaseReason, at int64) ([]string, error) {
	rows, err := q.QueryContext(ctx, `UPDATE permission_requests SET state='released', release_reason=?, resolved_at=? WHERE state='pending' RETURNING id`, string(reason), at)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// PendingMatching finds pending requests of a session for a tool call, for native-answer detection (§7.2 c).
func (permissions) PendingMatching(ctx context.Context, q Querier, sessionID, toolName, inputHash string) ([]PermissionRequest, error) {
	return queryPerms(ctx, q, `SELECT `+permCols+` FROM permission_requests WHERE state='pending' AND session_id=? AND tool_name=? AND input_hash=? ORDER BY requested_at`, sessionID, toolName, inputHash)
}

// AwaitingOutcome finds the most recent resolved-but-uncorrelated request for a tool call within the
// correlation window (§7.4, U4): delivered requests, and requests released because the owner answered natively.
func (permissions) AwaitingOutcome(ctx context.Context, q Querier, sessionID, toolName, inputHash string, sinceMs int64) (PermissionRequest, error) {
	p, err := scanPerm(q.QueryRowContext(ctx, `SELECT `+permCols+` FROM permission_requests
		WHERE session_id=? AND tool_name=? AND input_hash=? AND outcome IS NULL AND resolved_at>=?
		  AND (state='delivered' OR (state='released' AND release_reason='native_answered'))
		ORDER BY resolved_at DESC LIMIT 1`, sessionID, toolName, inputHash, sinceMs))
	if errors.Is(err, sql.ErrNoRows) {
		return p, ErrNotFound
	}
	return p, err
}

// ---------------------------------------------------------------- permission_decisions

// PermissionDecision is a verified, signed phone decision (§7.3.1).
type PermissionDecision struct {
	ID             string
	RequestID      string
	Kind           contract.DecisionKind
	Note           *string
	DeviceID       string
	SigningKeyID   string
	Statement      []byte // exact signed bytes
	Signature      []byte // DER ECDSA
	ChallengeID    string
	HookOutput     string // JSON
	DecidedAt      int64
	IdempotencyKey string
}

type decisions struct{}

// PermissionDecisions is the permission_decisions repository.
var PermissionDecisions decisions

const decCols = `id,request_id,kind,note,device_id,signing_key_id,statement,signature,challenge_id,hook_output,decided_at,idempotency_key`

func scanDecision(s interface{ Scan(...any) error }) (PermissionDecision, error) {
	var d PermissionDecision
	var note sql.NullString
	var kind string
	err := s.Scan(&d.ID, &d.RequestID, &kind, &note, &d.DeviceID, &d.SigningKeyID, &d.Statement, &d.Signature, &d.ChallengeID, &d.HookOutput, &d.DecidedAt, &d.IdempotencyKey)
	d.Kind, d.Note = contract.DecisionKind(kind), pstr(note)
	return d, err
}

func (decisions) Insert(ctx context.Context, q Querier, d PermissionDecision) error {
	_, err := q.ExecContext(ctx, `INSERT INTO permission_decisions(`+decCols+`) VALUES(`+placeholders(12)+`)`,
		d.ID, d.RequestID, string(d.Kind), nstr(d.Note), d.DeviceID, d.SigningKeyID, d.Statement, d.Signature, d.ChallengeID, d.HookOutput, d.DecidedAt, d.IdempotencyKey)
	return err
}

func (decisions) ByRequest(ctx context.Context, q Querier, requestID string) (PermissionDecision, error) {
	d, err := scanDecision(q.QueryRowContext(ctx, `SELECT `+decCols+` FROM permission_decisions WHERE request_id=?`, requestID))
	if errors.Is(err, sql.ErrNoRows) {
		return d, ErrNotFound
	}
	return d, err
}

func (decisions) ByIdempotencyKey(ctx context.Context, q Querier, key string) (PermissionDecision, error) {
	d, err := scanDecision(q.QueryRowContext(ctx, `SELECT `+decCols+` FROM permission_decisions WHERE idempotency_key=?`, key))
	if errors.Is(err, sql.ErrNoRows) {
		return d, ErrNotFound
	}
	return d, err
}

// All streams every decision in decided_at order to fn (vector audit verify / export). fn returning an
// error stops the iteration.
func (decisions) All(ctx context.Context, q Querier, fn func(PermissionDecision) error) error {
	rows, err := q.QueryContext(ctx, `SELECT `+decCols+` FROM permission_decisions ORDER BY decided_at, id`)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		d, err := scanDecision(rows)
		if err != nil {
			return err
		}
		if err := fn(d); err != nil {
			return err
		}
	}
	return rows.Err()
}

// CountPendingBySession is the number of pending requests of a session (state machine input).
func (permissions) CountPendingBySession(ctx context.Context, q Querier, sessionID string) (int, error) {
	var n int
	err := q.QueryRowContext(ctx, `SELECT count(*) FROM permission_requests WHERE state='pending' AND session_id=?`, sessionID).Scan(&n)
	return n, err
}

// AbandonPendingBySession abandons every pending request of a session (process lost, session ended, §7.2 f)
// and returns their ids.
func (permissions) AbandonPendingBySession(ctx context.Context, q Querier, sessionID, reason string, at int64) ([]string, error) {
	rows, err := q.QueryContext(ctx, `UPDATE permission_requests SET state='abandoned', release_reason=CASE WHEN ? IN ('session_gone','shim_disconnected','native_deny') THEN ? ELSE 'session_gone' END,
		resolved_at=? WHERE state='pending' AND session_id=? RETURNING id`, reason, reason, at, sessionID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}
