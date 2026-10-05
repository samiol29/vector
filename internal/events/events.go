// Package events builds and validates normalized Vector events (vector.event/1, §9).
//
// An Event is what the adapter and the daemon's collectors produce before the store assigns the
// monotonic sequence number; Envelope turns it into the wire form shared with the iOS app.
package events

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"sync"
	"time"

	"github.com/oklog/ulid/v2"

	"github.com/samiol29/vector/internal/contract"
)

// Schema is the envelope schema identifier. It only changes if the envelope itself changes (§9.1).
const Schema = "vector.event/1"

// Event is a normalized event before persistence.
type Event struct {
	ID            string
	Type          string
	Severity      contract.Severity
	OccurredAt    time.Time
	ReceivedAt    time.Time
	SessionID     string // Vector session id (ULID); empty when not session-scoped
	ProjectID     string
	Source        contract.EventSource
	Data          json.RawMessage
	UnknownFields []string // names only, never values (§5.4)
}

// Warning is a non-fatal adapter finding (missing field, unknown key, ...).
type Warning struct {
	Code    string // e.g. "missing_field", "unknown_field"
	Message string
}

// Option customises an Event under construction.
type Option func(*Event)

// WithSession scopes the event to a session.
func WithSession(id string) Option { return func(e *Event) { e.SessionID = id } }

// WithProject scopes the event to a project.
func WithProject(id string) Option { return func(e *Event) { e.ProjectID = id } }

// WithSeverity overrides the registry's default severity.
func WithSeverity(s contract.Severity) Option { return func(e *Event) { e.Severity = s } }

// WithSource sets the event source.
func WithSource(s contract.EventSource) Option { return func(e *Event) { e.Source = s } }

// WithTimes sets occurred/received times (defaults: now).
func WithTimes(occurred, received time.Time) Option {
	return func(e *Event) { e.OccurredAt, e.ReceivedAt = occurred, received }
}

// WithUnknownFields records the names of unrecognised top-level keys.
func WithUnknownFields(names []string) Option { return func(e *Event) { e.UnknownFields = names } }

// WithID forces the event id (tests, replay).
func WithID(id string) Option { return func(e *Event) { e.ID = id } }

// Errors returned by New and Validate.
var (
	ErrUnknownType  = errors.New("events: unregistered event type")
	ErrDataMismatch = errors.New("events: data does not match the registered type")
)

// New builds an event of a registered type. data must be (a pointer to) the Go type the registry
// declares for typ, so a handler cannot emit a payload the app would fail to decode.
func New(typ string, data any, opts ...Option) (Event, error) {
	info, ok := contract.EventTypes[typ]
	if !ok {
		return Event{}, fmt.Errorf("%w: %q", ErrUnknownType, typ)
	}
	rv := reflect.ValueOf(data)
	for rv.Kind() == reflect.Pointer {
		rv = rv.Elem()
	}
	if !rv.IsValid() || rv.Type() != info.Data {
		return Event{}, fmt.Errorf("%w: %s wants %s, got %T", ErrDataMismatch, typ, info.Data, data)
	}
	raw, err := json.Marshal(data)
	if err != nil {
		return Event{}, fmt.Errorf("events: marshal data: %w", err)
	}
	now := time.Now()
	e := Event{ID: NewID(now), Type: typ, Severity: info.DefaultSeverity, OccurredAt: now, ReceivedAt: now, Data: raw,
		Source: contract.EventSource{Kind: contract.SourceKindDaemon, Name: "daemon"}}
	for _, o := range opts {
		o(&e)
	}
	return e, nil
}

// Validate checks that an event read back from storage or the wire is well formed.
func (e Event) Validate() error {
	info, ok := contract.EventTypes[e.Type]
	if !ok {
		return fmt.Errorf("%w: %q", ErrUnknownType, e.Type)
	}
	if e.ID == "" {
		return errors.New("events: empty id")
	}
	if !e.Severity.Valid() {
		return fmt.Errorf("events: invalid severity %q", e.Severity)
	}
	ptr := reflect.New(info.Data)
	if err := json.Unmarshal(e.Data, ptr.Interface()); err != nil {
		return fmt.Errorf("%w: %w", ErrDataMismatch, err)
	}
	return nil
}

// Decode unmarshals the event data into T.
func Decode[T any](e Event) (T, error) {
	var v T
	err := json.Unmarshal(e.Data, &v)
	return v, err
}

// Envelope renders the wire form with the store-assigned sequence number.
func (e Event) Envelope(seq int64) contract.EventEnvelope {
	env := contract.EventEnvelope{
		Schema: Schema, Seq: seq, ID: e.ID, Type: e.Type, Severity: e.Severity,
		OccurredAt: contract.FromTime(e.OccurredAt), ReceivedAt: contract.FromTime(e.ReceivedAt),
		Source: e.Source, Data: e.Data, UnknownFields: e.UnknownFields,
	}
	if env.UnknownFields == nil {
		env.UnknownFields = []string{}
	}
	if env.Data == nil {
		env.Data = json.RawMessage(`{}`)
	}
	if e.SessionID != "" {
		env.SessionID = &e.SessionID
	}
	if e.ProjectID != "" {
		env.ProjectID = &e.ProjectID
	}
	return env
}

var (
	entropyMu sync.Mutex
	entropy   = ulid.Monotonic(rand.Reader, 0)
)

// NewID returns a ULID for time t. IDs generated in the same millisecond still sort in creation order.
func NewID(t time.Time) string {
	entropyMu.Lock()
	defer entropyMu.Unlock()
	return ulid.MustNew(ulid.Timestamp(t), entropy).String()
}
