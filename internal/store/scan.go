package store

import (
	"database/sql"
	"strings"
)

// Small helpers for nullable columns. Row structs use pointers for NULLable columns.

func nstr(p *string) any {
	if p == nil {
		return nil
	}
	return *p
}

func nint(p *int64) any {
	if p == nil {
		return nil
	}
	return *p
}

func nintI(p *int) any {
	if p == nil {
		return nil
	}
	return *p
}

func pstr(n sql.NullString) *string {
	if !n.Valid {
		return nil
	}
	return &n.String
}

func pint(n sql.NullInt64) *int64 {
	if !n.Valid {
		return nil
	}
	return &n.Int64
}

func pintI(n sql.NullInt64) *int {
	if !n.Valid {
		return nil
	}
	v := int(n.Int64)
	return &v
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

// S returns a pointer to a string literal (readability helper for tests and callers).
func S(s string) *string { return &s }

// I returns a pointer to an int64.
func I(i int64) *int64 { return &i }

func placeholders(n int) string { return strings.TrimSuffix(strings.Repeat("?,", n), ",") }
