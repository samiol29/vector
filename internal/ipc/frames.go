package ipc

import (
	"encoding/json"
	"time"

	"github.com/samiol29/vector/internal/contract"
)

// HookInfo is everything the shim knows about one hook invocation besides the payload itself.
type HookInfo struct {
	Event            string
	Permission       bool // PermissionRequest: frame type permission_request
	Raw              json.RawMessage
	Truncated        bool
	Now              time.Time
	MonoNS           int64
	PPID             int
	PPIDStartUS      int64
	BridgeSessionID  string
	ClaudeCodeRemote string
}

// NewHookFrame assembles the shim -> daemon frame of §5.3 step 2.
func NewHookFrame(h HookInfo) Frame {
	f := Frame{V: ProtocolVersion, Type: contract.IPCFrameTypeHook, Event: &h.Event, Raw: h.Raw}
	if h.Permission {
		f.Type = contract.IPCFrameTypePermissionRequest
	}
	ts := contract.FromTime(h.Now)
	f.ShimTS = &ts
	f.ShimMono, f.PPID = &h.MonoNS, &h.PPID
	if h.PPIDStartUS != 0 {
		f.PPIDStart = &h.PPIDStartUS
	}
	if h.BridgeSessionID != "" {
		f.BridgeSessionID = &h.BridgeSessionID
	}
	if h.ClaudeCodeRemote != "" {
		f.ClaudeCodeRemote = &h.ClaudeCodeRemote
	}
	if h.Truncated {
		t := true
		f.Truncated = &t
	}
	return f
}
