package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

// AuditRecord is one audit_log row. The table is never pruned (§7.6, §8).
type AuditRecord struct {
	ID          string
	At          int64
	ActorKind   string // device | cli | daemon
	DeviceID    *string
	Action      string // e.g. "permission.decision", "auth.session", "device.revoke"
	Target      *string
	Result      string // ok | denied | conflict | invalid | bad_signature | challenge_expired | error
	Detail      string // JSON
	RemoteAddr  *string
	TSUserLogin *string
}

type auditRepo struct{}

// Audit is the audit_log repository.
var Audit auditRepo

const auditCols = `id,at,actor_kind,device_id,action,target,result,detail,remote_addr,ts_user_login`

func scanAudit(s interface{ Scan(...any) error }) (AuditRecord, error) {
	var a AuditRecord
	var dev, target, addr, login sql.NullString
	err := s.Scan(&a.ID, &a.At, &a.ActorKind, &dev, &a.Action, &target, &a.Result, &a.Detail, &addr, &login)
	a.DeviceID, a.Target, a.RemoteAddr, a.TSUserLogin = pstr(dev), pstr(target), pstr(addr), pstr(login)
	return a, err
}

func (auditRepo) Insert(ctx context.Context, q Querier, a AuditRecord) error {
	if a.Detail == "" {
		a.Detail = "{}"
	}
	_, err := q.ExecContext(ctx, `INSERT INTO audit_log(`+auditCols+`) VALUES(?,?,?,?,?,?,?,?,?,?)`, a.ID, a.At, a.ActorKind, nstr(a.DeviceID), a.Action, nstr(a.Target), a.Result, a.Detail, nstr(a.RemoteAddr), nstr(a.TSUserLogin))
	return err
}

func (auditRepo) Get(ctx context.Context, q Querier, id string) (AuditRecord, error) {
	a, err := scanAudit(q.QueryRowContext(ctx, `SELECT `+auditCols+` FROM audit_log WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return a, ErrNotFound
	}
	return a, err
}

// AuditKind maps the API's `kind` filter to action prefixes.
var AuditKind = map[string]string{"decisions": "permission.", "auth": "auth.", "devices": "device.", "admin": "admin."}

// List returns records newest first, older than beforeMs (0 = newest), optionally of one kind.
func (auditRepo) List(ctx context.Context, q Querier, beforeMs int64, limit int, kind string) ([]AuditRecord, error) {
	var where []string
	var args []any
	if beforeMs > 0 {
		where, args = append(where, "at<?"), append(args, beforeMs)
	}
	if kind != "" {
		prefix, ok := AuditKind[kind]
		if !ok {
			return nil, fmt.Errorf("store: unknown audit kind %q", kind)
		}
		where, args = append(where, "action LIKE ? ESCAPE '\\'"), append(args, strings.ReplaceAll(prefix, "_", `\_`)+"%")
	}
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	query := `SELECT ` + auditCols + ` FROM audit_log`
	if len(where) > 0 {
		query += ` WHERE ` + strings.Join(where, " AND ")
	}
	rows, err := q.QueryContext(ctx, query+fmt.Sprintf(` ORDER BY at DESC, id DESC LIMIT %d`, limit), args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []AuditRecord{}
	for rows.Next() {
		a, err := scanAudit(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// Since streams records with at >= sinceMs in ascending order (vector audit export).
func (auditRepo) Since(ctx context.Context, q Querier, sinceMs int64, fn func(AuditRecord) error) error {
	rows, err := q.QueryContext(ctx, `SELECT `+auditCols+` FROM audit_log WHERE at>=? ORDER BY at, id`, sinceMs)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		a, err := scanAudit(rows)
		if err != nil {
			return err
		}
		if err := fn(a); err != nil {
			return err
		}
	}
	return rows.Err()
}
