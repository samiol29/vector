# Hook-schema adapters

Claude Code's hook payloads are not a stable API, so Vector isolates them behind an adapter per schema generation (spec §5.4). The current one is `internal/claude/adapter/claudehooks202610` (`source.adapter = "claudehooks/2026-10"`), written from payloads recorded on Claude Code 2.1.289 (`test/fixtures/hooks`).

## Contract

```go
type Adapter interface {
    Name() string
    Normalize(hook string, raw json.RawMessage, meta ipc.Meta, ctx Context) Result
    StorableRaw(hook string, raw json.RawMessage) json.RawMessage
}
```

`Normalize` is a pure function of the frame (`hook` is the event name from the shim, `raw` the hook's stdin object, `meta` the shim's context) plus an optional read-only `Context`. It returns:

- **`Events`**: normalized `vector.event/1` events (types in `docs/events.md`), unscoped: `source.claude_session_id` is set, the daemon resolves it to a Vector session id before storing.
- **`Warnings`**: non-fatal findings (`unknown_field`, `missing_field`, `unknown_event`, `hook_name_mismatch`, `dropped_internal_subagent_stop`).
- **`Facts`**: typed observations for the session and permission subsystems (permission mode, cwd, tool name, minimised tool input and its hash, risk flags, bridge id, …). Facts never carry prompt text, tool output or file contents.

(The spec sketches `Normalize` as returning only events and warnings; the facts are what let the session state machine and the arbiter work without re-parsing Claude's payloads. No other package ever sees raw hook JSON.)

## Rules every adapter follows

1. **Required fields.** Each event lists the fields that must be present (`PreToolUse`: `session_id`, `tool_name`; `PermissionRequest` additionally an object `tool_input`; …). Missing ones produce a single `hook.parse_error` event naming them, `Facts.ParseError = true`, and no other event. A `PermissionRequest` parse error means no decision: the native prompt.
2. **Unknown keys** are recorded on the event as `unknown_fields` (names only, never values) so drift shows up in Health. Keys observed in 2.1.289 but not in the spec's table (`prompt_id`, `effort`, `scratchpad_dir`, `old_cwd`/`new_cwd`, …) are part of the known set, so real traffic produces none (a test enforces this).
3. **Unknown event names** become `claude.unknown_event {name}`.
4. **The internal `SubagentStop`** (empty `agent_type`, no open `SubagentStart` for that `agent_id`; fires once after every turn) is dropped and its `last_assistant_message` is never read. `Context.SubagentOpen` answers "is there an open start?".
5. **`SessionStart(source=compact)`** is the same session: it yields only `context.compacted`.
6. **Content stays out.** Prompts are measured, not kept (`prompt_preview_chars = 0`). The assistant's last message is kept only as a redacted, clipped preview (`turn_preview_chars`, default 200). Tool inputs go through `internal/claude/minimize` (spec §9.3); every stored string goes through `internal/redact`.
7. **`StorableRaw`** is what `raw_hook_events` keeps for 72 h: the same keys, secrets redacted, `prompt` / `last_assistant_message` / `tool_response` / `custom_instructions` replaced by `«dropped:N chars»` (or a clipped preview where configured), `tool_input` replaced by its minimised form. Replaying stored frames through a newer adapter is therefore possible without ever having kept conversation content.

## Adding a generation

1. Capture real payloads for the new Claude Code version (the Phase 0 spike in `spike/phase0` shows how) and add redacted fixtures under `test/fixtures/hooks/<version>/`.
2. Create `internal/claude/adapter/claudehooks<yyyymm>/` implementing `Adapter`; reuse `minimize` and `redact`.
3. Golden-test every fixture (`go test -update` writes `testdata/golden/*.golden.json`; **review them by hand**, they are the behaviour contract) and fuzz `Normalize`.
4. Register it in the adapter selection used by `vector doctor` (tested Claude Code version range) and keep the previous adapter until its range is retired.

The normalized schema (`schema/vector.schema.json`) does not change for a new generation.
