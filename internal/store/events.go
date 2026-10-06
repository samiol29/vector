package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/samiol29/vector/internal/contract"
	"github.com/samiol29/vector/internal/events"
)

type eventsRepo struct{}

// Events is the events repository. `seq` (AUTOINCREMENT) is the monotonic SSE cursor.
var Events eventsRepo

// Insert stores e and returns its sequence number. e is validated first so malformed events never reach SSE.
func (eventsRepo) Insert(ctx context.Context, q Querier, e events.Event) (int64, error) {
	if err := e.Validate(); err != nil {
		return 0, err
	}
	var adapter, agent, tool, unknown any
	if e.Source.Adapter != nil {
		adapter = *e.Source.Adapter
	}
	if e.Source.AgentID != nil {
		agent = *e.Source.AgentID
	}
	if e.Source.ToolUseID != nil {
		tool = *e.Source.ToolUseID
	}
	if len(e.UnknownFields) > 0 {
		b, _ := json.Marshal(e.UnknownFields)
		unknown = string(b)
	}
	var session, project any
	if e.SessionID != "" {
		session = e.SessionID
	}
	if e.ProjectID != "" {
		project = e.ProjectID
	}
	res, err := q.ExecContext(ctx, `INSERT INTO events(id,schema,type,severity,occurred_at,received_at,session_id,project_id,source_kind,source_name,agent_id,tool_use_id,data,adapter,unknown_fields)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		e.ID, events.Schema, e.Type, string(e.Severity), e.OccurredAt.UnixMilli(), e.ReceivedAt.UnixMilli(), session, project,
		string(e.Source.Kind), e.Source.Name, agent, tool, string(e.Data), adapter, unknown)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// eventSelect joins the Claude session id into the envelope source (§9.1 example).
const eventSelect = `SELECT e.seq,e.id,e.schema,e.type,e.severity,e.occurred_at,e.received_at,e.session_id,e.project_id,e.source_kind,e.source_name,e.agent_id,e.tool_use_id,e.data,e.adapter,e.unknown_fields,s.claude_session_id
	FROM events e LEFT JOIN sessions s ON s.id=e.session_id`

func scanEventJoined(s interface{ Scan(...any) error }) (contract.EventEnvelope, error) {
	var cs sql.NullString
	var env contract.EventEnvelope
	var schema, typ, sev, kind, name, data, id string
	var occurred, received, seq int64
	var session, project, agent, tool, adapter, unknown sql.NullString
	if err := s.Scan(&seq, &id, &schema, &typ, &sev, &occurred, &received, &session, &project, &kind, &name, &agent, &tool, &data, &adapter, &unknown, &cs); err != nil {
		return env, err
	}
	env = contract.EventEnvelope{Schema: schema, Seq: seq, ID: id, Type: typ, Severity: contract.Severity(sev),
		OccurredAt: contract.FromMillis(occurred), ReceivedAt: contract.FromMillis(received),
		Source: contract.EventSource{Kind: contract.SourceKind(kind), Name: name, Adapter: pstr(adapter), AgentID: pstr(agent), ToolUseID: pstr(tool), ClaudeSessionID: pstr(cs)},
		Data:   json.RawMessage(data), UnknownFields: []string{}, SessionID: pstr(session), ProjectID: pstr(project)}
	if unknown.Valid {
		_ = json.Unmarshal([]byte(unknown.String), &env.UnknownFields)
	}
	return env, nil
}

func queryEvents(ctx context.Context, q Querier, query string, args ...any) ([]contract.EventEnvelope, error) {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []contract.EventEnvelope{}
	for rows.Next() {
		e, err := scanEventJoined(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// Get returns one event by sequence number.
func (eventsRepo) Get(ctx context.Context, q Querier, seq int64) (contract.EventEnvelope, error) {
	list, err := queryEvents(ctx, q, eventSelect+` WHERE e.seq=?`, seq)
	if err != nil {
		return contract.EventEnvelope{}, err
	}
	if len(list) == 0 {
		return contract.EventEnvelope{}, ErrNotFound
	}
	return list[0], nil
}

// EventFilter selects events for the feed. Results are newest first, paged by BeforeSeq.
type EventFilter struct {
	SessionID string
	ProjectID string
	Types     []string // exact type names
	MinSev    contract.Severity
	BeforeSeq int64 // 0 = from the newest
	Limit     int   // default 100, max 500
}

var severityRank = map[contract.Severity]int{contract.SeverityDebug: 0, contract.SeverityInfo: 1, contract.SeverityNotice: 2, contract.SeverityWarning: 3, contract.SeverityCritical: 4}

func (eventsRepo) List(ctx context.Context, q Querier, f EventFilter) ([]contract.EventEnvelope, error) {
	var where []string
	var args []any
	if f.SessionID != "" {
		where, args = append(where, "e.session_id=?"), append(args, f.SessionID)
	}
	if f.ProjectID != "" {
		where, args = append(where, "e.project_id=?"), append(args, f.ProjectID)
	}
	if len(f.Types) > 0 {
		where = append(where, "e.type IN ("+placeholders(len(f.Types))+")")
		for _, t := range f.Types {
			args = append(args, t)
		}
	}
	if f.MinSev != "" {
		var allowed []string
		for s, r := range severityRank {
			if r >= severityRank[f.MinSev] {
				allowed = append(allowed, string(s))
			}
		}
		where = append(where, "e.severity IN ("+placeholders(len(allowed))+")")
		for _, s := range allowed {
			args = append(args, s)
		}
	}
	if f.BeforeSeq > 0 {
		where, args = append(where, "e.seq<?"), append(args, f.BeforeSeq)
	}
	limit := f.Limit
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	query := eventSelect
	if len(where) > 0 {
		query += ` WHERE ` + strings.Join(where, " AND ")
	}
	return queryEvents(ctx, q, query+fmt.Sprintf(` ORDER BY e.seq DESC LIMIT %d`, limit), args...)
}

// Since returns events with seq > after in ascending order (SSE resume), at most limit.
func (eventsRepo) Since(ctx context.Context, q Querier, after int64, limit int) ([]contract.EventEnvelope, error) {
	if limit <= 0 {
		limit = 1000
	}
	return queryEvents(ctx, q, eventSelect+fmt.Sprintf(` WHERE e.seq>? ORDER BY e.seq ASC LIMIT %d`, limit), after)
}

// Bounds returns the oldest retained and newest sequence numbers (0, 0 when empty): the SSE broker uses
// them to decide between resume and reset (§10.4).
func (eventsRepo) Bounds(ctx context.Context, q Querier) (oldest, newest int64, err error) {
	var o, n sql.NullInt64
	err = q.QueryRowContext(ctx, `SELECT min(seq), max(seq) FROM events`).Scan(&o, &n)
	return o.Int64, n.Int64, err
}

// LastSeq returns the highest sequence number ever assigned (AUTOINCREMENT survives pruning), 0 if none.
func (eventsRepo) LastSeq(ctx context.Context, q Querier) (int64, error) {
	var n sql.NullInt64
	err := q.QueryRowContext(ctx, `SELECT seq FROM sqlite_sequence WHERE name='events'`).Scan(&n)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return n.Int64, err
}

// DeleteBefore removes up to batch events older than beforeMs and returns how many were deleted.
func (eventsRepo) DeleteBefore(ctx context.Context, q Querier, beforeMs int64, batch int) (int64, error) {
	res, err := q.ExecContext(ctx, `DELETE FROM events WHERE seq IN (SELECT seq FROM events WHERE occurred_at<? ORDER BY seq LIMIT ?)`, beforeMs, batch)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// ---------------------------------------------------------------- raw_hook_events

type rawHook struct{}

// RawHookEvents is the raw_hook_events repository (72 h debugging capture of REDACTED frames).
var RawHookEvents rawHook

// RawHookEvent is a redacted raw frame kept for adapter replay.
type RawHookEvent struct {
	ID          string
	ReceivedAt  int64
	HookEvent   string
	Frame       string // redacted JSON
	ParseStatus string // ok | parse_error | unknown_event | dropped
}

func (rawHook) Insert(ctx context.Context, q Querier, r RawHookEvent) error {
	_, err := q.ExecContext(ctx, `INSERT INTO raw_hook_events(id,received_at,hook_event,frame,parse_status) VALUES(?,?,?,?,?)`, r.ID, r.ReceivedAt, r.HookEvent, r.Frame, r.ParseStatus)
	return err
}

func (rawHook) Recent(ctx context.Context, q Querier, hookEvent string, limit int) ([]RawHookEvent, error) {
	query := `SELECT id,received_at,hook_event,frame,parse_status FROM raw_hook_events`
	var args []any
	if hookEvent != "" {
		query += ` WHERE hook_event=?`
		args = append(args, hookEvent)
	}
	rows, err := q.QueryContext(ctx, query+` ORDER BY received_at DESC, id DESC LIMIT ?`, append(args, limit)...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []RawHookEvent
	for rows.Next() {
		var r RawHookEvent
		if err := rows.Scan(&r.ID, &r.ReceivedAt, &r.HookEvent, &r.Frame, &r.ParseStatus); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (rawHook) DeleteBefore(ctx context.Context, q Querier, beforeMs int64, batch int) (int64, error) {
	res, err := q.ExecContext(ctx, `DELETE FROM raw_hook_events WHERE id IN (SELECT id FROM raw_hook_events WHERE received_at<? LIMIT ?)`, beforeMs, batch)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// DeleteBeyond keeps only the newest keep rows and deletes up to batch older ones (size cap, §8).
func (rawHook) DeleteBeyond(ctx context.Context, q Querier, keep, batch int) (int64, error) {
	res, err := q.ExecContext(ctx, `DELETE FROM raw_hook_events WHERE id IN (
		SELECT id FROM raw_hook_events ORDER BY received_at DESC, id DESC LIMIT ? OFFSET ?)`, batch, keep)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// CountTypeSince counts stored events of one type received at or after sinceMs (health: parse errors in the last 24 h).
func (eventsRepo) CountTypeSince(ctx context.Context, q Querier, typ string, sinceMs int64) (int, error) {
	var n int
	err := q.QueryRowContext(ctx, `SELECT count(*) FROM events WHERE type=? AND received_at>=?`, typ, sinceMs).Scan(&n)
	return n, err
}
