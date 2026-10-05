# Sessions (internal/sessions, internal/ingest)

Implements spec §6. A session is one Claude Code conversation keyed by Claude's `session_id`; its status is **derived from events only** (nothing a client can set).

## State machine

`sessions.Next(status, signal, pendingPermissions)` is a pure function; `machine_test.go` pins the whole table by hand. Signals come from hook events (`UserPromptSubmit` → working, `Stop` → idle, `StopFailure` → errored, `Notification(idle_prompt | agent_needs_input | elicitation_dialog)` → needs_input, `SessionEnd` → ended, …) and from the arbiter (`PermissionRequested`, `PermissionSettled`) and the liveness sweep (`lost`, `stale`).

**Interpretations of §6.2** (nothing in the spec is changed; these are the readings that make the diagram executable):

- *awaiting_permission → working, not idle, after a decision or a `PostToolUse`.* The diagram's arrow is labelled "decision returned / PostToolUse" and points at `idle`, but the turn is still in flight at that moment and `Stop` is what ends it; sending the session to `idle` would make the status flicker between tool calls. The rev-3 exception stands: a deny+interrupt or a native deny emits no `Stop`, so that decision itself returns the session to `idle`.
- *Parallel tool calls.* A `PreToolUse` or `PostToolUse` of another call never hides a pending request: while `PendingPermissions > 0` the status stays `awaiting_permission`.
- *`idle_prompt` while idle → needs_input.* The hook fires 60 s after a finished turn (OBSERVED), i.e. when the session is idle, not working.
- *Stragglers after `SessionEnd`* (a late `Stop`) do not resurrect an ended session; a new `UserPromptSubmit` or `SessionStart` does (resume).
- *lost / stale remember where they came from.* The pre-loss status is stored in `status_reason` (`process_lost;was=working`), so any later hook event restores it, even after a daemon restart. A held request disappears with the process, so `awaiting_permission` is restored as `working`.

## Identity and lineage

`(pid, pid_start_us)` comes from the shim. `SessionStart` with `source ∈ {clear, resume, fork}` on a process that already hosted a session links `predecessor_session_id` to the last one seen there. `source = compact` is the same session: no new row, no lineage, only `context.compacted`. The same Claude session id reporting from another process is a rebinding (`session.process_changed`); if the old process is still alive the session is `contended` (both processes are remembered in memory and the row keeps the newest, because §8 has a single pid column), and a sweep clears the flag when only one is left.

## Remote Control id latch (§6.1)

The first frame carrying `CLAUDE_CODE_BRIDGE_SESSION_ID` latches it onto the process; frames that omit it (`SessionStart`, `SessionEnd`) change nothing; every session of that process inherits it; it is cleared when the process is lost or the session rebinds to another process. After a daemon restart the latch is rebuilt from the database.

## Ordering

Frames carry `shim_mono` (nanoseconds, comparable across processes on this boot). A frame older than the newest already applied for its session (a spooled frame delivered late) still records its events but cannot roll the state back or overwrite the activity.

## Liveness, wake, recovery

- Every 10 s `Liveness.Sweep` checks each non-ended session: `kill(pid, 0)` **and** the `kinfo_proc` start time (a recycled PID is dead). All known processes of a contended session must be gone before it is lost. Sessions with no known process: `working` and silent for 10 min → lost; `idle` / `needs_input` / `errored` and silent for 6 h → stale (display only, no alert). The decision is re-checked inside the write transaction, so a session that spoke between the read and the write is left alone.
- Losing a session abandons its pending permission requests (reason `session_gone`), marks running subagents `partial`, clears its Remote Control id, and reports `LostInfo` (the daemon alerts when `Was` was working or awaiting).
- `WakeDetector` compares wall-clock and monotonic gaps every 5 s; macOS's monotonic clock stops during sleep, so the difference is the time asleep (OBSERVED in Phase 0: 69.7 s asleep read as mono 5.0 s vs wall 74.7 s). A wake triggers an immediate sweep.
- `ingest.Recover` (§6.4): record whether the previous run ended without `clean_shutdown_at` (→ crash), release pending requests with `daemon_restart` (and fix sessions that were waiting on them), replay the spool in batches (each file deleted only after its frames commit; an unappliable frame is skipped, a store failure keeps it), sweep liveness, then backfill from `~/.claude/projects/*/*.jsonl` modified in the last 24 h: **names and mtimes only, never content**. The project directory name is decoded by walking the real directory tree and only accepted if exactly one existing path encodes to it; otherwise the session has no cwd.

## Raw frames

`raw_hook_events` keeps every frame in `StorableRaw` form (secrets redacted, conversation and tool output replaced by length markers) for 72 h, plus a 100 000-row cap so heavy use cannot exceed the 200 MB database budget.
