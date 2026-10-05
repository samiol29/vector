package store

import (
	"context"
	"database/sql"
	"fmt"
	"testing"
)

// MarkCorruptForTest simulates a failed integrity check (tests only).
func (s *Store) MarkCorruptForTest(err error) { s.markCorrupt(err) }

// SetMaxPagesForTest caps the database size on the writer connection to simulate a full disk.
func (s *Store) SetMaxPagesForTest(t testing.TB, pages int) {
	t.Helper()
	if err := s.Write(context.Background(), func(context.Context, *sql.Tx) error { return nil }); err != nil && !s.Degraded() {
		t.Fatal(err)
	}
	w, _ := s.writerAndReader()
	if err := w.Exec(context.Background(), fmt.Sprintf("PRAGMA max_page_count=%d", pages)); err != nil {
		t.Fatal(err)
	}
}
