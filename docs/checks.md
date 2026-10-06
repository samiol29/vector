# Checks (`internal/checks`)

Implements spec §12.2 and phase 11: configured checks run on the Mac, observable from the phone, never defined by it.

## Configured model

`[[project]]` / `[[project.check]]` of `config.toml` (§12.2) reach this package as `ProjectConfig` / `CheckConfig` (the TOML decoder and `~` expansion are the config loader's job, phase 13). `checks.Load` validates **all** of it and returns every problem at once, or the definitions and nothing else:

* check name `[A-Za-z0-9][A-Za-z0-9._-]{0,63}`, project name likewise (spaces allowed), id `"<project>/<name>"`, no duplicates; project path a clean absolute path;
* `kind` one of the schema's (`test|build|lint|typecheck|other`, default `other`); `timeout_s` 1–3600 (required); at most 64 arguments of ≤ 4 KiB, no NUL; at most 256 checks;
* `argv[0]` is a bare name (looked up in the login `PATH`) or a clean absolute path. Relative paths (`./x`, `bin/x`), shell metacharacters in the executable, and any shell or wrapper that turns a string into a command (`sh bash zsh dash ksh fish env sudo xargs nohup nice time timeout watch …`) are rejected: point `argv` at a script instead. Metacharacters in *arguments* are fine, because arguments are never interpreted.
* `remote_trigger` defaults to true (§8). The output cap is the spec's fixed 8 KiB tail, not configurable.

`Runner.Reload` mirrors a valid configuration into `check_definitions` (and creates the project rows; `pr_tracking` from config applies only when a project is first created, because the phone can change it afterwards through the signed admin action) and swaps it in atomically. An invalid reload changes nothing. Runs of removed or changed checks are cancelled; a definition kept only for its history is marked `remote_trigger = 0`. Reload is CLI-only (`vector checks reload`, phase 13): there is no API route for it.

## Execution

`exec` (never a shell) of `argv` with the project directory as cwd, the **login environment** captured once at start (`CaptureLoginEnv`: the one fixed `/bin/zsh -lc env`, the only shell invocation in the package; if it fails the daemon's `PATH`/`HOME` are used), stdin closed, stdout and stderr merged. The executable is resolved against that `PATH`, **ignoring relative entries**, so a binary planted in the project cannot hijack a check. The process runs in its own process group. Output goes into a 64 KiB ring that never blocks the child; at the end it is sanitised (valid UTF-8, no ANSI/control characters or line separators), **redacted**, and cut to the last 8 KiB with an `[earlier output truncated]` marker. Output never appears in events, logs or notifications, only in `check_runs.output_tail`.

Outcome: exit 0 → `passed`; non-zero → `failed` with the exit code (death by signal: `128 + signal`, noted in the tail); timeout → `timed_out`; cancel, shutdown or removal → `cancelled` (no exit code). A run that cannot start (missing or non-executable program, vanished project directory) is `failed` with no exit code and `could not start: …` in the tail; the state enum has no separate "error", so that text is how the app tells it from a test failure. A run is never recorded as passed unless the process exited 0 by itself.

**Process safety.** On timeout or cancel the whole group gets SIGTERM, then SIGKILL after a 3 s grace period; after every run (also a successful one) the group is SIGKILLed once more so nothing the check started outlives it. `Wait` is bounded (`WaitDelay`) so a grandchild holding the pipe cannot hang it. `Close()` cancels everything, kills the groups and waits; afterwards the runner refuses work (`ErrClosed`). `Recover()` (at daemon start) marks runs a crashed daemon left `queued`/`running` as `cancelled`.

## Queue and concurrency

One run per project at a time (runs of one project execute in arrival order), different projects in parallel, at most `MaxParallel` (4) running overall. Queue depth is 1 per check: a trigger while the check is queued returns the queued run (no new row); a trigger while it runs queues one follow-up. Nothing runs on the ingest, API or arbiter paths; the API call returns the queued run id at once. Timers (timeout, grace) come from an injected clock.

## Triggers and the API

`Run(ctx, checkID, trigger)` takes only a check id and a trigger from `phone`, `cli` or `schedule` (no scheduler exists in the spec's config, so `schedule` is available to a future caller); `observed_claude` is rejected. The phone trigger additionally needs `remote_trigger`. Unknown ids (including anything shaped like a command or path) are `ErrUnknownCheck`. The API's existing routes (`POST /checks/{check_id}/run`, `POST /checks/runs/{id}/cancel`, `GET /checks/{check_id}/runs`) are unchanged in shape; `403` for `remote_trigger = false`, `404` for unknown check/run, `409` for cancelling a finished run, `503` when the runner is closed. No route accepts a command, argument, path or environment.

Runs record `head_oid` and `dirty` from the stored git state of the project's repository (read from `git_states`, never by running git here); with no git state or a git error they are left unknown rather than guessed. Checks do not depend on git: a non-repository project runs the same.

## Passive observation

`Observe(event)` (a publisher hook) matches `tool.started` for Bash against the project's checks: the command, split into the segments of a compound command (`&&`, `||`, `;`, `|`), must **start with every word of a configured argv**. A match records a `check_runs` row (`observed_claude`, state `observed`, no `check_id`, the session id, tail `observed Claude running <check id>`) and `check.observed`; `tool.succeeded`/`tool.failed` (matched by `tool_use_id`, else the session's latest) finish it with `: ok` or `: failed (exit code unverified)` (E8: the exit code is not known, so none is stored). Because observed rows have no `check_id`, per-check latest status and project health never see them. Observation only queues (256 deep, dropping when full) and never executes anything.

## Events

`check.started` (running), `check.finished` (passed/failed/timed_out/cancelled; `warning` when failed or timed out) and `check.observed` already exist in the registry; they are inserted in the same transaction as the state change and published after commit, so they follow the normal sequence/SSE rules. No schema change.

## Deferred

Phase 12: the `Notifier` interface (`CheckFailed`, called for failed/timed_out runs that are not observed) is the only seam to notifications. Phase 13: TOML decoding and validation call-site, `vector checks reload`, wiring `Recover`/`Reload`/`Observe`/`Close` into the daemon, the login-environment capture at start, the runner as `api.Config.Checks`.
