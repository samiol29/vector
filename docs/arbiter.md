# Permission arbiter (`internal/arbiter`)

Implements spec §7 and phase 9. It sits between three things: the IPC server (a held `PermissionRequest` hook), the auth service (verified signed decisions) and the ingest pipeline (native answers seen as `PostToolUse`/`PostToolUseFailure`).

```
ipc.Handler.BeginPermission ─► record frame (ingest) ─► hold decision ─► persist row ─► heldSession.Wait ──► hook output | nil
POST …/decision ─► auth.Decide ─► Arbiter.ApplyDecision (same tx) ─► commit ─► Arbiter.Settled ─► wakes Wait
ingest PostToolUse ─► Arbiter.OnToolEvent (same tx) ─► commit ─► AfterCommit ─► wakes Wait
```

## Rules that cannot be bent

* **Nothing but a verified decision row ever becomes an Allow.** `Wait` returns output only by re-reading the request's state: `delivered` → the stored, validator-checked `hook_output` of its single decision row; anything else (released, abandoned, error, timeout) → `nil`, i.e. the native prompt. Every error path (frame not recorded, malformed request, store failure, panic, notifier failure, unknown policy, unavailable presence) ends as `ErrNoDecision` / `nil`.
* **One authoritative outcome.** The request row moves out of `pending` exactly once, by `UPDATE … WHERE state='pending'` (§7.4). The phone decision, the timeout, a native answer, a presence return, a vanished shim and a lost session all race on that statement; the loser sees 0 rows and does nothing. A decision that loses returns 409 from `ApplyDecision`, which rolls back the auth job, so **its challenge is not consumed**.
* **Decisions need a waiter.** `ApplyDecision` refuses (409) a request this process is not holding a shim for (for example after a daemon restart: recovery already released such rows as `daemon_restart`), and a request past `expires_at` even if its timer has not run yet.
* **Output construction.** `BuildOutput` only produces the five documented decisions and then runs `ipc.ValidateHookOutput`. `allow_session_rule` forwards only the `rules` of the request's own first `addRules` suggestion (behavior `allow`, no redaction marker in it) with `destination` forced to `session`; `allow_accept_edits` is offered only when the observed mode is `default` and the tool is `Edit`/`MultiEdit`/`Write`/`NotebookEdit`, and emits only `setMode acceptEdits` for the session. `Offered()` (also what `GET /permissions` shows) and `BuildOutput` share one implementation, so the app cannot be offered what the server would refuse. A note (≤ 200 chars, committed to by the signature) is appended to a deny message only.

## Hold decision (§7.2), in this order

`degraded` (store unavailable) → `presence` (owner active, or presence source missing/unknown) → `no_device` (no device with the approve scope, an unrevoked approval key and a route other than `none`; `api.Server.Deliverable`) → `policy` (project `native_only`, or the policy could not be read) → `never_remote` (config patterns, `neverremote.go`). Any of these records the request as `released` with that reason and answers the shim at once. Otherwise the request is `pending` for `hold_seconds` (default 60, clamped to 120).

## Release triggers while held

| Trigger | Result row | Notes |
|---|---|---|
| valid phone decision | `delivered` | output from the decision row |
| `expires_at` (timer) | `released/timeout` | a decision that committed first still wins |
| `PostToolUse`/`PostToolUseFailure`, same session, tool and input hash | `released/native_answered` + `outcome` | oldest identical request only; runs inside ingest's transaction, wakes after commit (`ingest.ToolEventsCommitted`) |
| shim socket closed | `abandoned/native_deny` if Claude Code is still alive, else `abandoned/shim_disconnected` | session returns to idle (no `Stop` follows a native deny) |
| owner active again (`Run` ← `Presence.Subscribe`) | `released/presence` | |
| session ended / lost (`OnStatusChange`, `OnSessionGone`, `Wake`) | `abandoned/session_gone` | liveness already abandons rows directly; `Wake` lets the waiter notice |
| route lost, owner goes away | nothing | §15: in-flight holds expire normally; only new requests stop being held |

A delivered or native-answered request later gets `outcome` from a matching tool event within 120 s (U4). The UI says "delivered", never "allowed", until then.

## Interpretations

* A request whose challenge outlives nothing: the decision challenge expires at `min(expires_at, now + 90 s)` (§7.3.1), so after the hold ends a late phone decision is answered `410 challenge_expired` by the auth layer before the arbiter's `409` can apply; the `409` is what a decision racing a native answer or another device gets.
* `native_deny` versus `shim_disconnected` is decided by asking the session inspector whether the Claude Code process recorded for the session is still alive when the shim vanishes (the spec names the reason but not the test).
* `never_remote` patterns are matched generously (every segment of a compound command, bare command for a trailing ` *`) because a miss is the unsafe direction.
* Requests released immediately are still stored (§7.2 "record 'released: …'") and emit `permission.released`; only held requests emit `permission.requested` and make the session `awaiting_permission`.

## Deferred (later phases, interfaces in place)

`Notifier` (phase 12: alerts, Live Activity), a config-backed `Policy` and `never_remote` list (phase 13), and the daemon wiring that registers `Arbiter` as `ingest.Config.ToolEvents`, `api.Config.Arbiter`, the ipc `Handler`, `OnChange` and the presence/routes sources (phase 13). Without a `Notifier` or alert-route source a request is never held.
