// Package migrations holds the embedded, forward-only SQL migrations and the code that applies them.
package migrations

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

//go:embed *.sql
var files embed.FS

// Errors returned by Apply.
var (
	// ErrDatabaseNewer means the database was migrated by a newer Vector; downgrades are not supported.
	ErrDatabaseNewer = errors.New("migrations: database schema is newer than this binary")
	// ErrChecksumMismatch means an already-applied migration was edited after the fact.
	ErrChecksumMismatch = errors.New("migrations: applied migration file changed")
)

// Migration is one embedded SQL file.
type Migration struct {
	Version  int
	Name     string
	SQL      string
	Checksum string // hex sha256 of the file
}

var nameRe = regexp.MustCompile(`^(\d{4})_([a-z0-9_]+)\.sql$`)

// All returns the embedded migrations in version order, validating that versions are contiguous from 1.
func All() ([]Migration, error) {
	entries, err := fs.ReadDir(files, ".")
	if err != nil {
		return nil, err
	}
	var out []Migration
	for _, e := range entries {
		m := nameRe.FindStringSubmatch(e.Name())
		if m == nil {
			return nil, fmt.Errorf("migrations: bad file name %q (want NNNN_name.sql)", e.Name())
		}
		v, _ := strconv.Atoi(m[1])
		b, err := fs.ReadFile(files, path.Join(".", e.Name()))
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(b)
		out = append(out, Migration{Version: v, Name: m[2], SQL: string(b), Checksum: hex.EncodeToString(sum[:])})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Version < out[j].Version })
	for i, m := range out {
		if m.Version != i+1 {
			return nil, fmt.Errorf("migrations: versions must be contiguous from 1, found %04d at position %d", m.Version, i+1)
		}
	}
	return out, nil
}

// Latest is the newest known schema version.
func Latest() int {
	all, err := All()
	if err != nil {
		panic(err)
	}
	return len(all)
}

const (
	keyVersion  = "schema_version"
	keyChecksum = "migration_%04d_sha256"
)

// Version reports the schema version recorded in schema_meta (0 for a database without it).
func Version(ctx context.Context, db *sql.DB) (int, error) {
	var exists int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_master WHERE type='table' AND name='schema_meta'`).Scan(&exists); err != nil {
		return 0, err
	}
	if exists == 0 {
		return 0, nil
	}
	var v string
	err := db.QueryRowContext(ctx, `SELECT value FROM schema_meta WHERE key=?`, keyVersion).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(v)
}

// Apply brings db up to the latest schema. Each migration runs in its own transaction and records its
// checksum; it is a no-op on an up-to-date database. It returns the versions applied by this call.
func Apply(ctx context.Context, db *sql.DB) ([]int, error) {
	all, err := All()
	if err != nil {
		return nil, err
	}
	current, err := Version(ctx, db)
	if err != nil {
		return nil, fmt.Errorf("migrations: read version: %w", err)
	}
	if current > len(all) {
		return nil, fmt.Errorf("%w: database %d, binary %d", ErrDatabaseNewer, current, len(all))
	}
	// Verify already-applied migrations were not edited.
	for _, m := range all[:current] {
		var sum string
		err := db.QueryRowContext(ctx, `SELECT value FROM schema_meta WHERE key=?`, fmt.Sprintf(keyChecksum, m.Version)).Scan(&sum)
		if errors.Is(err, sql.ErrNoRows) {
			continue // databases created before checksums were recorded
		}
		if err != nil {
			return nil, err
		}
		if sum != m.Checksum {
			return nil, fmt.Errorf("%w: %04d_%s", ErrChecksumMismatch, m.Version, m.Name)
		}
	}
	var applied []int
	for _, m := range all[current:] {
		if err := applyOne(ctx, db, m); err != nil {
			return applied, fmt.Errorf("migrations: apply %04d_%s: %w", m.Version, m.Name, err)
		}
		applied = append(applied, m.Version)
	}
	return applied, nil
}

func applyOne(ctx context.Context, db *sql.DB, m Migration) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, m.SQL); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)`); err != nil {
		return err
	}
	for k, v := range map[string]string{keyVersion: strconv.Itoa(m.Version), fmt.Sprintf(keyChecksum, m.Version): m.Checksum,
		fmt.Sprintf("migration_%04d_applied_at", m.Version): strconv.FormatInt(time.Now().UnixMilli(), 10)} {
		if _, err := tx.ExecContext(ctx, `INSERT INTO schema_meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, k, v); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// TableNames lists user tables in db (excluding sqlite internals), sorted.
func TableNames(ctx context.Context, db *sql.DB) ([]string, error) {
	rows, err := db.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		out = append(out, strings.ToLower(n))
	}
	return out, rows.Err()
}
