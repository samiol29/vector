package events_test

import (
	"encoding/json"
	"errors"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/samiol29/vector/internal/contract"
	"github.com/samiol29/vector/internal/events"
)

func TestNewUsesRegistryDefaultsAndValidates(t *testing.T) {
	e, err := events.New(contract.EventTypeToolStarted, contract.DataToolStarted{Tool: "Bash", Summary: "npm test"},
		events.WithSession("01JSESSION"), events.WithSource(contract.EventSource{Kind: contract.SourceKindClaudeHook, Name: "PreToolUse"}))
	if err != nil {
		t.Fatal(err)
	}
	if e.Severity != contract.SeverityInfo || e.SessionID != "01JSESSION" || len(e.ID) != 26 {
		t.Fatalf("unexpected event %+v", e)
	}
	if err := e.Validate(); err != nil {
		t.Fatal(err)
	}
	// pointer payloads are accepted too
	if _, err := events.New(contract.EventTypeToolStarted, &contract.DataToolStarted{Tool: "x", Summary: "y"}); err != nil {
		t.Fatal(err)
	}
	d, err := events.Decode[contract.DataToolStarted](e)
	if err != nil || d.Tool != "Bash" {
		t.Fatalf("decode: %v %+v", err, d)
	}
}

func TestNewRejectsUnknownTypeAndWrongPayload(t *testing.T) {
	if _, err := events.New("tool.exploded", contract.DataToolStarted{}); !errors.Is(err, events.ErrUnknownType) {
		t.Fatalf("got %v", err)
	}
	if _, err := events.New(contract.EventTypeToolStarted, contract.DataToolFailed{}); !errors.Is(err, events.ErrDataMismatch) {
		t.Fatalf("got %v", err)
	}
	if _, err := events.New(contract.EventTypeToolStarted, nil); !errors.Is(err, events.ErrDataMismatch) {
		t.Fatalf("got %v", err)
	}
}

func TestEveryRegisteredTypeRoundTripsThroughEnvelope(t *testing.T) {
	for typ, info := range contract.EventTypes {
		payload := reflectNew(info.Data)
		e, err := events.New(typ, payload)
		if err != nil {
			t.Fatalf("%s: %v", typ, err)
		}
		env := e.Envelope(42)
		b, err := json.Marshal(env)
		if err != nil {
			t.Fatal(err)
		}
		var back contract.EventEnvelope
		if err := json.Unmarshal(b, &back); err != nil {
			t.Fatalf("%s: %v", typ, err)
		}
		if back.Schema != events.Schema || back.Seq != 42 || back.Type != typ || back.Severity != info.DefaultSeverity {
			t.Fatalf("%s: bad envelope %+v", typ, back)
		}
		if back.UnknownFields == nil {
			t.Fatalf("%s: unknown_fields must be [] not null", typ)
		}
	}
}

func TestEnvelopeTimesAreMillisecondUTC(t *testing.T) {
	at := time.Date(2026, 10, 5, 8, 41, 2, 113_999_999, time.UTC)
	e, _ := events.New(contract.EventTypeSessionEnded, contract.DataSessionEnded{Reason: "clear"}, events.WithTimes(at, at.Add(6*time.Millisecond)))
	b, _ := json.Marshal(e.Envelope(1))
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	if m["occurred_at"] != "2026-10-05T08:41:02.113Z" || m["received_at"] != "2026-10-05T08:41:02.119Z" {
		t.Fatalf("got %v %v", m["occurred_at"], m["received_at"])
	}
}

func TestValidateRejectsCorruptData(t *testing.T) {
	e, _ := events.New(contract.EventTypeSessionEnded, contract.DataSessionEnded{Reason: "clear"})
	e.Data = json.RawMessage(`{"reason": 7}`)
	if err := e.Validate(); !errors.Is(err, events.ErrDataMismatch) {
		t.Fatalf("got %v", err)
	}
	e.Type = "nope"
	if err := e.Validate(); !errors.Is(err, events.ErrUnknownType) {
		t.Fatalf("got %v", err)
	}
}

func TestIDsAreUniqueAndSortInCreationOrder(t *testing.T) {
	now := time.Now()
	const n = 2000
	ids := make([]string, n)
	for i := range ids {
		ids[i] = events.NewID(now) // same millisecond on purpose
	}
	if !sort.StringsAreSorted(ids) {
		t.Fatal("ids created in one millisecond are not monotonically sorted")
	}
	seen := map[string]bool{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 500; i++ {
				id := events.NewID(time.Now())
				mu.Lock()
				if seen[id] {
					t.Errorf("duplicate id %s", id)
				}
				seen[id] = true
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
}
