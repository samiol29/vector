// Package audit is the audit trail's writer, exporter and verifier (spec §7.6, §11.2). It uses the one `audit_log` table
// the auth service already writes (never pruned) and adds: daemon-level rows (configuration reloads), a JSONL export that
// is complete and self-checking, and verification of every stored signature against the device public keys.
package audit

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	"github.com/samiol29/vector/internal/events"
	"github.com/samiol29/vector/internal/redact"
	"github.com/samiol29/vector/internal/store"
)

// Entry is one audit row to write.
type Entry struct {
	Actor    string // device | cli | daemon
	DeviceID string
	Action   string
	Target   string
	Result   string // ok | denied | conflict | invalid | bad_signature | challenge_expired | error
	Detail   map[string]any
}

// Writer appends rows to audit_log.
type Writer struct {
	Store *store.Store
	Now   func() time.Time
}

func (w Writer) now() time.Time {
	if w.Now != nil {
		return w.Now()
	}
	return time.Now()
}

// Record writes one row in its own transaction. String values in the detail pass through the secret redactor.
func (w Writer) Record(ctx context.Context, e Entry) error {
	return w.Store.Write(ctx, func(ctx context.Context, tx *sql.Tx) error { return w.RecordTx(ctx, tx, e) })
}

// RecordTx writes one row inside the caller's transaction.
func (w Writer) RecordTx(ctx context.Context, q store.Querier, e Entry) error {
	if e.Actor == "" {
		e.Actor = "daemon"
	}
	detail := "{}"
	if len(e.Detail) > 0 {
		clean, _ := redact.Value(e.Detail).(map[string]any)
		b, err := json.Marshal(clean)
		if err != nil {
			return err
		}
		detail = string(b)
	}
	rec := store.AuditRecord{ID: events.NewID(w.now()), At: w.now().UnixMilli(), ActorKind: e.Actor, Action: e.Action, Result: e.Result, Detail: detail}
	if e.DeviceID != "" {
		rec.DeviceID = &e.DeviceID
	}
	if e.Target != "" {
		rec.Target = &e.Target
	}
	if rec.Result == "" {
		return fmt.Errorf("audit: result is required")
	}
	return store.Audit.Insert(ctx, q, rec)
}
