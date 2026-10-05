// Package adapter defines the boundary between Claude Code's hook payloads and Vector's normalized events
// (§5.4). One adapter exists per known hook-schema generation; an adapter is a pure function of the raw
// payload plus a tiny read-only Context, so a new Claude Code generation is a new file plus fixtures and the
// normalized schema never changes.
package adapter

import (
	"encoding/json"

	"github.com/samiol29/vector/internal/claude/minimize"
	"github.com/samiol29/vector/internal/events"
	"github.com/samiol29/vector/internal/ipc"
)

// Config carries the privacy settings that decide how much text an event may keep (§18.1 [privacy]).
type Config struct {
	PromptPreviewChars int // 0 = never keep any prompt text (default)
	TurnPreviewChars   int // preview of the assistant's last message on turn.completed (default 200; 0 = none)
}

// DefaultConfig returns the spec defaults.
func DefaultConfig() Config { return Config{PromptPreviewChars: 0, TurnPreviewChars: 200} }

// Context is the little the daemon knows that an adapter needs. It may be nil.
type Context interface {
	// SubagentOpen reports whether (session, agent) has a SubagentStart without a matching stop yet. It is
	// what distinguishes a real subagent's SubagentStop from the internal once-per-turn one (§5.4).
	SubagentOpen(claudeSessionID, agentID string) bool
}

// Facts are typed observations the session and permission subsystems need from one hook event. They are
// extracted by the adapter so no other package parses Claude's payloads. Nothing here carries prompt text,
// tool output or file contents; ToolInput is already minimised and redacted.
type Facts struct {
	Hook            string // frame event name as received
	ClaudeSessionID string
	Dropped         bool // event intentionally ignored (internal SubagentStop)
	ParseError      bool // required fields were missing: do not act on this event (a PermissionRequest gets no decision)
	UnknownEvent    bool

	Cwd            string
	OldCwd, NewCwd string // CwdChanged
	TranscriptPath string // path only; Vector only ever stats it (§1)
	PermissionMode string // "" when the event does not carry one
	Model, Title   string
	StartSource    string // SessionStart.source
	EndReason      string // SessionEnd.reason

	AgentID, AgentType string
	ToolName           string
	ToolUseID          string
	ToolInput          minimize.Result // set for events that carry tool_input
	HasToolInput       bool
	RiskFlags          []string
	Suggestions        json.RawMessage // permission_suggestions, redacted (PermissionRequest)

	NotificationType string
	Trigger          string // PreCompact
	ErrorType        string // StopFailure
	ErrorPreview     string // PostToolUseFailure (redacted, <= 200)
	IsInterrupt      bool
	DurationMS       *int64
	PromptLength     int
	MessagePreview   string
	PromptID         string

	// From the shim frame, not the payload.
	BridgeSessionID string
	PID             int
	PIDStartUS      int64
	ObservedAt      int64 // unix ms the shim recorded
}

// Result is the outcome of normalising one hook frame.
type Result struct {
	Events   []events.Event
	Warnings []events.Warning
	Facts    Facts
}

// Adapter normalizes one generation of Claude Code hook payloads.
type Adapter interface {
	// Name is recorded on every event as source.adapter, e.g. "claudehooks/2026-10".
	Name() string
	// Normalize turns one frame (hook event name + raw stdin object) into events and facts.
	Normalize(hook string, raw json.RawMessage, meta ipc.Meta, ctx Context) Result
	// StorableRaw returns the form of raw that may be kept in raw_hook_events for 72 h: same structure,
	// secrets redacted, conversational content and tool output replaced by length markers.
	StorableRaw(hook string, raw json.RawMessage) json.RawMessage
}
