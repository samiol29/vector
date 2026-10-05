// Package contract holds the wire types shared with the iOS app. Everything in contract_gen.go is
// generated from schema/vector.schema.json by tools/contractgen; hand-written helpers live in this file.
package contract

import (
	"encoding/json"
	"fmt"
	"time"
)

// TimeLayout is the fixed wire format: UTC, millisecond precision (matches the §9.1 envelope).
const TimeLayout = "2006-01-02T15:04:05.000Z"

// Time is a timestamp that always serialises as UTC with millisecond precision.
type Time struct{ time.Time }

// Now returns the current time truncated to milliseconds.
func Now() Time { return FromTime(time.Now()) }

// FromTime converts t to a wire Time (UTC, millisecond precision).
func FromTime(t time.Time) Time { return Time{t.UTC().Truncate(time.Millisecond)} }

// FromMillis converts unix milliseconds (the database representation) to a wire Time.
func FromMillis(ms int64) Time { return FromTime(time.UnixMilli(ms)) }

// Ptr returns a pointer to t, for optional contract fields.
func (t Time) Ptr() *Time { return &t }

// MarshalJSON implements json.Marshaler.
func (t Time) MarshalJSON() ([]byte, error) {
	return json.Marshal(t.UTC().Truncate(time.Millisecond).Format(TimeLayout))
}

// UnmarshalJSON accepts RFC 3339 with or without fractional seconds.
func (t *Time) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	p, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return fmt.Errorf("contract: invalid timestamp %q: %w", s, err)
	}
	*t = FromTime(p)
	return nil
}
