package arbiter

import (
	"context"

	"github.com/samiol29/vector/internal/ipc"
)

// Hooks takes one-way hook frames (ingest.Pipeline).
type Hooks interface {
	Hook(ctx context.Context, f ipc.Frame, m ipc.Meta)
}

// Handler is the ipc.Handler the daemon runs: one-way hooks go to the ingest pipeline, permission requests to the arbiter.
type Handler struct {
	Hooks   Hooks
	Arbiter *Arbiter
}

func (h Handler) Hook(ctx context.Context, f ipc.Frame, m ipc.Meta) { h.Hooks.Hook(ctx, f, m) }

func (h Handler) BeginPermission(ctx context.Context, f ipc.Frame, m ipc.Meta, peer ipc.PeerCred) (ipc.PermissionSession, error) {
	return h.Arbiter.BeginPermission(ctx, f, m, peer)
}

var _ ipc.Handler = Handler{}
