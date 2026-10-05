// Package claudehooks202610 is the adapter for the Claude Code hook schema as observed on 2.1.289
// (October 2026): the payload keys, required fields and quirks in docs/verification.md and the fixtures
// in test/fixtures/hooks. A later schema generation gets a sibling package; nothing else changes.
package claudehooks202610

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/samiol29/vector/internal/claude/adapter"
	"github.com/samiol29/vector/internal/claude/minimize"
	"github.com/samiol29/vector/internal/contract"
	"github.com/samiol29/vector/internal/events"
	"github.com/samiol29/vector/internal/ipc"
	"github.com/samiol29/vector/internal/redact"
)

// Name identifies this adapter on events (source.adapter).
const Name = "claudehooks/2026-10"

// Adapter implements adapter.Adapter.
type Adapter struct{ cfg adapter.Config }

// New returns the adapter with the given privacy configuration.
func New(cfg adapter.Config) *Adapter { return &Adapter{cfg: cfg} }

var _ adapter.Adapter = (*Adapter)(nil)

// Name implements adapter.Adapter.
func (a *Adapter) Name() string { return Name }

// eventSpec lists, per hook event, the fields that must be present and the extra keys the schema defines.
type eventSpec struct {
	required []string
	extra    []string
}

// commonKeys appear on (nearly) every event (OBSERVED, docs/verification.md).
var commonKeys = setOf("session_id", "transcript_path", "cwd", "hook_event_name", "permission_mode", "prompt_id", "scratchpad_dir", "effort",
	"agent_id", "agent_type")

var specs = map[string]eventSpec{
	"SessionStart":       {[]string{"session_id"}, []string{"source", "model", "session_title"}},
	"SessionEnd":         {[]string{"session_id", "reason"}, nil},
	"UserPromptSubmit":   {[]string{"session_id"}, []string{"prompt"}},
	"PreToolUse":         {[]string{"session_id", "tool_name"}, []string{"tool_name", "tool_input", "tool_use_id"}},
	"PostToolUse":        {[]string{"session_id", "tool_name"}, []string{"tool_name", "tool_input", "tool_use_id", "tool_response", "duration_ms"}},
	"PostToolUseFailure": {[]string{"session_id", "tool_name"}, []string{"tool_name", "tool_input", "tool_use_id", "error", "is_interrupt", "duration_ms"}},
	"PermissionRequest":  {[]string{"session_id", "tool_name", "tool_input"}, []string{"tool_name", "tool_input", "permission_suggestions"}},
	"PermissionDenied":   {[]string{"session_id", "tool_name"}, []string{"tool_name", "tool_input", "tool_use_id", "reason"}},
	"Notification":       {[]string{"session_id", "notification_type"}, []string{"message", "notification_type"}},
	"Stop":               {[]string{"session_id"}, []string{"last_assistant_message", "stop_hook_active", "background_tasks", "session_crons"}},
	"StopFailure":        {[]string{"session_id"}, []string{"error", "error_type", "error_details", "last_assistant_message", "stop_hook_active", "background_tasks", "session_crons"}},
	"SubagentStart":      {[]string{"session_id", "agent_id"}, nil},
	"SubagentStop":       {[]string{"session_id", "agent_id"}, []string{"agent_transcript_path", "last_assistant_message", "stop_hook_active", "background_tasks", "session_crons"}},
	"CwdChanged":         {[]string{"session_id", "new_cwd"}, []string{"old_cwd", "new_cwd"}},
	"PreCompact":         {[]string{"session_id", "trigger"}, []string{"trigger", "custom_instructions"}},
}

func setOf(keys ...string) map[string]bool {
	m := make(map[string]bool, len(keys))
	for _, k := range keys {
		m[k] = true
	}
	return m
}

// Normalize implements adapter.Adapter.
func (a *Adapter) Normalize(hook string, raw json.RawMessage, meta ipc.Meta, ctx adapter.Context) adapter.Result {
	res := adapter.Result{Facts: adapter.Facts{Hook: hook, BridgeSessionID: meta.BridgeSessionID, PID: meta.PPID, PIDStartUS: meta.PPIDStartUS}}
	occurred := meta.ShimTS
	if occurred.IsZero() {
		occurred = meta.ReceivedAt
	}
	received := meta.ReceivedAt
	if received.IsZero() {
		received = occurred
	}
	res.Facts.ObservedAt = occurred.UnixMilli()

	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		a.parseError(&res, hook, "", []string{"raw"}, occurred, received, nil)
		return res
	}
	get := func(k string) string { return strField(m, k) }
	res.Facts.ClaudeSessionID = get("session_id")
	src := contract.EventSource{Kind: contract.SourceKindClaudeHook, Name: hook, Adapter: ptr(Name)}
	if res.Facts.ClaudeSessionID != "" {
		src.ClaudeSessionID = ptr(res.Facts.ClaudeSessionID)
	}
	if v := get("agent_id"); v != "" {
		src.AgentID = ptr(v)
	}
	if v := get("tool_use_id"); v != "" {
		src.ToolUseID = ptr(v)
	}

	if name := get("hook_event_name"); name != "" && name != hook {
		res.Warnings = append(res.Warnings, events.Warning{Code: "hook_name_mismatch", Message: fmt.Sprintf("frame says %q, payload says %q", hook, name)})
	}
	spec, known := specs[hook]
	if !known {
		res.Facts.UnknownEvent = true
		res.Warnings = append(res.Warnings, events.Warning{Code: "unknown_event", Message: hook})
		a.emit(&res, contract.EventTypeClaudeUnknownEvent, contract.DataClaudeUnknownEvent{Name: redact.String(clipRunes(hook, 64))}, src, occurred, received, nil)
		return res
	}

	unknown := unknownKeys(m, spec)
	for _, k := range unknown {
		res.Warnings = append(res.Warnings, events.Warning{Code: "unknown_field", Message: k})
	}
	var missing []string
	for _, k := range spec.required {
		if !hasNonEmpty(m, k) {
			missing = append(missing, k)
		}
	}
	if len(missing) > 0 {
		a.parseError(&res, hook, res.Facts.ClaudeSessionID, missing, occurred, received, unknown)
		return res
	}

	f := &res.Facts
	f.Cwd, f.TranscriptPath, f.PermissionMode = get("cwd"), get("transcript_path"), get("permission_mode")
	f.AgentID, f.AgentType, f.ToolUseID, f.PromptID = get("agent_id"), get("agent_type"), get("tool_use_id"), get("prompt_id")
	if v, ok := intField(m, "duration_ms"); ok {
		f.DurationMS = &v
	}
	opts := []events.Option{events.WithSource(src), events.WithTimes(occurred, received), events.WithUnknownFields(unknown)}
	add := func(typ string, data any) { a.emitOpts(&res, typ, data, opts) }

	switch hook {
	case "SessionStart":
		f.Model, f.Title, f.StartSource = get("model"), redact.String(get("session_title")), get("source")
		if f.StartSource == "compact" { // §6.1: same session, only a marker
			add(contract.EventTypeContextCompacted, contract.DataContextCompacted{})
			break
		}
		add(contract.EventTypeSessionStarted, contract.DataSessionStarted{Source: orDefault(f.StartSource, "startup"), Model: optStr(f.Model), Title: optStr(f.Title), Cwd: optStr(redact.String(f.Cwd))})
	case "SessionEnd":
		f.EndReason = get("reason")
		add(contract.EventTypeSessionEnded, contract.DataSessionEnded{Reason: f.EndReason})
	case "UserPromptSubmit":
		prompt := get("prompt")
		f.PromptLength = utf8.RuneCountInString(prompt)
		d := contract.DataPromptSubmitted{Length: f.PromptLength}
		if a.cfg.PromptPreviewChars > 0 && prompt != "" {
			d.Preview = ptr(clipRunes(redact.String(prompt), a.cfg.PromptPreviewChars))
		}
		add(contract.EventTypePromptSubmitted, d)
	case "PreToolUse":
		a.toolFacts(f, m)
		add(contract.EventTypeToolStarted, contract.DataToolStarted{Tool: f.ToolName, Summary: f.ToolInput.Summary, Detail: f.ToolInput.Detail})
	case "PostToolUse":
		a.toolFacts(f, m)
		var dur *int
		if f.DurationMS != nil {
			d := int(*f.DurationMS)
			dur = &d
		}
		add(contract.EventTypeToolSucceeded, contract.DataToolSucceeded{Tool: f.ToolName, DurationMs: dur})
	case "PostToolUseFailure":
		a.toolFacts(f, m)
		f.ErrorPreview = clipRunes(redact.String(get("error")), 200)
		if b, ok := boolField(m, "is_interrupt"); ok {
			f.IsInterrupt = b
		}
		add(contract.EventTypeToolFailed, contract.DataToolFailed{Tool: f.ToolName, ErrorPreview: f.ErrorPreview})
	case "PermissionRequest":
		a.toolFacts(f, m)
		f.RiskFlags = minimize.RiskFlags(f.ToolName, m["tool_input"], f.Cwd)
		if s, ok := m["permission_suggestions"]; ok && len(s) > 0 && string(s) != "null" {
			f.Suggestions = redact.JSON(s)
		}
		// No event here: the arbiter emits permission.requested once it has decided whether to hold.
	case "PermissionDenied":
		a.toolFacts(f, m)
		add(contract.EventTypePermissionAutoDenied, contract.DataPermissionAutoDenied{Tool: f.ToolName})
	case "Notification":
		f.NotificationType = get("notification_type")
		d := contract.DataAttentionNeeded{Kind: f.NotificationType}
		if msg := get("message"); msg != "" {
			d.MessagePreview = ptr(clipRunes(redact.String(msg), 200))
		}
		add(contract.EventTypeAttentionNeeded, d)
	case "Stop":
		d := contract.DataTurnCompleted{}
		if msg := get("last_assistant_message"); msg != "" && a.cfg.TurnPreviewChars > 0 {
			f.MessagePreview = clipRunes(redact.String(msg), a.cfg.TurnPreviewChars)
			d.MessagePreview = &f.MessagePreview
		}
		add(contract.EventTypeTurnCompleted, d)
	case "StopFailure":
		f.ErrorType = firstNonEmpty(get("error_type"), get("error"), "unknown")
		f.ErrorType = clipRunes(redact.String(f.ErrorType), 80)
		add(contract.EventTypeTurnFailed, contract.DataTurnFailed{ErrorType: f.ErrorType})
	case "SubagentStart":
		add(contract.EventTypeSubagentStarted, contract.DataSubagent{AgentID: f.AgentID, AgentType: optStr(f.AgentType)})
	case "SubagentStop":
		if f.AgentType == "" && (ctx == nil || !ctx.SubagentOpen(f.ClaudeSessionID, f.AgentID)) {
			// The internal once-per-turn SubagentStop (OBSERVED): dropped, its last_assistant_message untouched.
			f.Dropped = true
			res.Warnings = append(res.Warnings, events.Warning{Code: "dropped_internal_subagent_stop", Message: f.AgentID})
			break
		}
		add(contract.EventTypeSubagentCompleted, contract.DataSubagent{AgentID: f.AgentID, AgentType: optStr(f.AgentType)})
	case "CwdChanged":
		f.NewCwd, f.OldCwd = get("new_cwd"), get("old_cwd")
		add(contract.EventTypeCwdChanged, contract.DataCwdChanged{Cwd: redact.String(f.NewCwd)})
	case "PreCompact":
		f.Trigger = get("trigger")
		add(contract.EventTypeContextCompacting, contract.DataContextCompacting{Trigger: f.Trigger})
	}
	return res
}

// toolFacts fills the tool-related facts from a tool event.
func (a *Adapter) toolFacts(f *adapter.Facts, m map[string]json.RawMessage) {
	f.ToolName = strField(m, "tool_name")
	f.ToolInput = minimize.Input(f.ToolName, m["tool_input"])
	f.HasToolInput = len(m["tool_input"]) > 0 && string(m["tool_input"]) != "null"
}

func (a *Adapter) parseError(res *adapter.Result, hook, sessionID string, missing []string, occurred, received time.Time, unknown []string) {
	res.Facts.ParseError = true
	res.Warnings = append(res.Warnings, events.Warning{Code: "missing_field", Message: strings.Join(missing, ",")})
	src := contract.EventSource{Kind: contract.SourceKindClaudeHook, Name: hook, Adapter: ptr(Name)}
	if sessionID != "" {
		src.ClaudeSessionID = ptr(sessionID)
	}
	a.emit(res, contract.EventTypeHookParseError, contract.DataHookParseError{Hook: redact.String(clipRunes(hook, 64)), MissingFields: missing}, src, occurred, received, unknown)
}

func (a *Adapter) emit(res *adapter.Result, typ string, data any, src contract.EventSource, occurred, received time.Time, unknown []string) {
	a.emitOpts(res, typ, data, []events.Option{events.WithSource(src), events.WithTimes(occurred, received), events.WithUnknownFields(unknown)})
}

func (a *Adapter) emitOpts(res *adapter.Result, typ string, data any, opts []events.Option) {
	e, err := events.New(typ, data, opts...)
	if err != nil {
		// A programming error (type/payload mismatch): surface it as a warning rather than losing the event silently.
		res.Warnings = append(res.Warnings, events.Warning{Code: "internal", Message: err.Error()})
		return
	}
	res.Events = append(res.Events, e)
}

// unknownKeys returns the sorted names of top-level keys the schema generation does not define.
func unknownKeys(m map[string]json.RawMessage, spec eventSpec) []string {
	known := map[string]bool{}
	for k := range commonKeys {
		known[k] = true
	}
	for _, k := range spec.extra {
		known[k] = true
	}
	for _, k := range spec.required {
		known[k] = true
	}
	var out []string
	for k := range m {
		if !known[k] {
			out = append(out, redact.String(clipRunes(k, 64)))
		}
	}
	sort.Strings(out)
	return out
}

// ---------------------------------------------------------------- stored raw frames

// dropKeys are payload members whose value is conversational content or tool output and is never stored.
var dropKeys = map[string]bool{"prompt": true, "last_assistant_message": true, "tool_response": true, "custom_instructions": true,
	"background_tasks": true, "session_crons": true}

// StorableRaw implements adapter.Adapter.
func (a *Adapter) StorableRaw(hook string, raw json.RawMessage) json.RawMessage {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return json.RawMessage(fmt.Sprintf(`{"_unparsed_bytes":%d}`, len(raw)))
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		switch {
		case k == "prompt":
			out[k] = a.keepText(v, a.cfg.PromptPreviewChars)
		case k == "last_assistant_message" && hook == "Stop":
			out[k] = a.keepText(v, a.cfg.TurnPreviewChars) // only the main turn's preview is ever configurable
		case k == "last_assistant_message":
			out[k] = dropMarker(v) // SubagentStop and others: a subagent's output is never stored
		case dropKeys[k]:
			out[k] = dropMarker(v)
		case k == "tool_input":
			var detail any
			_ = json.Unmarshal(minimize.Input(strField(m, "tool_name"), v).Detail, &detail)
			out[k] = detail
		default:
			out[k] = a.generic(v)
		}
	}
	b, err := json.Marshal(out)
	if err != nil {
		return json.RawMessage(`{"_unparsed_bytes":0}`)
	}
	return b
}

// keepText keeps at most n characters (redacted) of a string member, or a length marker when n is 0.
func (a *Adapter) keepText(v json.RawMessage, n int) any {
	var s string
	if json.Unmarshal(v, &s) != nil || n <= 0 {
		return dropMarker(v)
	}
	return clipRunes(redact.String(s), n)
}

func dropMarker(v json.RawMessage) string {
	var s string
	if json.Unmarshal(v, &s) == nil {
		return fmt.Sprintf("«dropped:%d chars»", utf8.RuneCountInString(s))
	}
	return fmt.Sprintf("«dropped:%d bytes»", len(bytes.TrimSpace(v)))
}

// generic redacts and bounds every string of an ordinary member.
func (a *Adapter) generic(v json.RawMessage) any {
	var x any
	d := json.NewDecoder(bytes.NewReader(v))
	d.UseNumber()
	if d.Decode(&x) != nil {
		return dropMarker(v)
	}
	return boundStrings(redact.Value(x))
}

func boundStrings(v any) any {
	switch x := v.(type) {
	case string:
		return clipRunes(x, 2000)
	case []any:
		if len(x) > 200 {
			x = x[:200]
		}
		for i := range x {
			x[i] = boundStrings(x[i])
		}
		return x
	case map[string]any:
		for k, e := range x {
			x[k] = boundStrings(e)
		}
		return x
	}
	return v
}

// ---------------------------------------------------------------- field helpers

func strField(m map[string]json.RawMessage, k string) string {
	v, ok := m[k]
	if !ok {
		return ""
	}
	var s string
	if json.Unmarshal(v, &s) != nil {
		return ""
	}
	return s
}

func hasNonEmpty(m map[string]json.RawMessage, k string) bool {
	v, ok := m[k]
	if !ok {
		return false
	}
	t := bytes.TrimSpace(v)
	if len(t) == 0 || string(t) == "null" || string(t) == `""` {
		return false
	}
	if k == "tool_input" { // must be an object
		return t[0] == '{'
	}
	return true
}

func intField(m map[string]json.RawMessage, k string) (int64, bool) {
	v, ok := m[k]
	if !ok {
		return 0, false
	}
	var n json.Number
	if json.Unmarshal(v, &n) != nil {
		return 0, false
	}
	i, err := n.Int64()
	if err != nil {
		f, ferr := n.Float64()
		if ferr != nil {
			return 0, false
		}
		return int64(f), true
	}
	return i, true
}

func boolField(m map[string]json.RawMessage, k string) (bool, bool) {
	v, ok := m[k]
	if !ok {
		return false, false
	}
	var b bool
	if json.Unmarshal(v, &b) != nil {
		return false, false
	}
	return b, true
}

func clipRunes(s string, n int) string {
	if n <= 0 || utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n]) + "…"
}

func ptr[T any](v T) *T { return &v }

func optStr(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func orDefault(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

func firstNonEmpty(vs ...string) string {
	for _, v := range vs {
		if v != "" {
			return v
		}
	}
	return ""
}
