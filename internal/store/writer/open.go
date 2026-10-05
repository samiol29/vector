package writer

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"

	_ "modernc.org/sqlite" // registers the "sqlite" driver

	"github.com/samiol29/vector/internal/store/migrations"
)

// CorruptError reports a database that failed PRAGMA quick_check.
type CorruptError struct{ Detail string }

func (e *CorruptError) Error() string { return "store: database failed quick_check: " + e.Detail }

// IsCorrupt reports whether err means the database file is damaged (SQLite corruption codes or a failed
// quick_check).
func IsCorrupt(err error) bool {
	var ce *CorruptError
	return Classify(err) == "corrupt" || errors.As(err, &ce)
}

// DSN builds the write connection string. The path is URI-escaped (the default data directory contains a
// space: "Application Support"). _txlock=immediate makes every transaction take the write lock up front.
func DSN(path string) string {
	u := url.URL{Path: path}
	return "file:" + u.EscapedPath() + "?_txlock=immediate&_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)"
}

// OpenDB opens the one write connection (this package is the only place that does, spec §17), verifies the
// file with quick_check and applies migrations. The returned handle is limited to a single connection so the
// writer goroutine and its PRAGMAs always share it.
func OpenDB(ctx context.Context, path string) (*sql.DB, error) {
	db, err := sql.Open("sqlite", DSN(path))
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	db.SetConnMaxLifetime(0)
	fail := func(err error) (*sql.DB, error) { _ = db.Close(); return nil, err }
	var check string
	if err := db.QueryRowContext(ctx, `PRAGMA quick_check`).Scan(&check); err != nil {
		return fail(fmt.Errorf("store: quick_check: %w", err))
	}
	if check != "ok" {
		return fail(&CorruptError{Detail: check})
	}
	if _, err := migrations.Apply(ctx, db); err != nil {
		return fail(err)
	}
	return db, nil
}
