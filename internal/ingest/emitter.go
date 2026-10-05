package ingest

import (
	"context"
	"database/sql"

	"github.com/samiol29/vector/internal/contract"
	"github.com/samiol29/vector/internal/events"
	"github.com/samiol29/vector/internal/store"
)

// Emitter stores daemon-originated events (daemon.started, wake_detected, ...) and publishes them after commit.
type Emitter struct {
	Store     *store.Store
	Publisher Publisher
}

// Emit validates, stores and publishes one event of a registered type.
func (e Emitter) Emit(ctx context.Context, typ string, data any, opts ...events.Option) (contract.EventEnvelope, error) {
	opts = append([]events.Option{events.WithSource(contract.EventSource{Kind: contract.SourceKindDaemon, Name: "daemon"})}, opts...)
	ev, err := events.New(typ, data, opts...)
	if err != nil {
		return contract.EventEnvelope{}, err
	}
	var seq int64
	if err := e.Store.Write(ctx, func(ctx context.Context, tx *sql.Tx) error {
		var err error
		seq, err = store.Events.Insert(ctx, tx, ev)
		return err
	}); err != nil {
		return contract.EventEnvelope{}, err
	}
	env := ev.Envelope(seq)
	if e.Publisher != nil {
		e.Publisher.Publish(env)
	}
	return env, nil
}
