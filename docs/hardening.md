# Hardening (Phase 17)

Spec §19 row 17: security checklist, fuzzing, soak, performance budgets. Everything here runs against the real binaries.

## Commands

| Command | What it checks |
|---|---|
| `make perf` | Performance budgets and the listener check (`test/e2e/hardening_test.go`). |
| `make soak SOAK_DURATION=2m` | Leaks and unbounded growth under fakeclaude load (`test/e2e/soak_test.go`, tags `e2e soak`). The release gate is `SOAK_DURATION=72h`. |
| `make fuzz FUZZTIME=60s` | Every `Fuzz*` target: shim stdin, adapter, minimiser, statement parser, IPC codec, hook-output validator, redaction, canonical JSON, audit export, config, check argv/env, git parsers. |
| `make test-go` / `make e2e` | The rest of the §11.3 checklist, below. |

## Performance budgets (§19)

Measured by `TestPerformanceBudgets` on an M-series Mac with ten live sessions, built without `-tags release`:

| Budget | Limit | Measured |
|---|---|---|
| Shim wall time p99 (async event, includes process spawn) | < 15 ms | 9 ms |
| Ingest to SSE p95 (`received_at` to client read) | < 150 ms | 37 ms |
| Daemon RSS, 10 live sessions | < 60 MB | 35 MiB |
| DB size | < 200 MB | 5 MiB after the run (the 30-day figure comes from the soak) |

Not measurable without the paid team or a device, so they stay in Phase 18: hook-to-APNs-request p95 (no route `apns` on the free team; the
`fakeapns` path is covered in `internal/notify`), app cold start on iPhone 12, NSE decrypt time.

## Soak

`TestSoak` runs `VECTOR_SOAK_SESSIONS` (default 3) sessions at `VECTOR_SOAK_RATE` tool calls per second each (default 0.5). Every 40th call is a
permission request that the software phone denies with a real signature, and every 200th ends the session and starts a new one. It samples daemon
RSS and database size 60 times over the run and fails on:

* any `PostToolUse`/`PreToolUse` hook that exits non-zero or prints on an async event (the shim must never disturb Claude Code);
* any permission whose shim reply is not exit 0 or whose signed deny is refused;
* fewer or more `tool.succeeded` events on the stream than hooks acknowledged (lost or duplicated events), a non-monotonic `seq`, or a stream reset;
* RSS growth of more than 20 MiB after the first quarter of the run, or any sample above the 60 MB budget;
* a database above 200 MB, or a daemon that does not exit 0 on SIGTERM.

Retention is exercised by `internal/store` pruning tests (30-day events, 72 h raw frames, hourly batches); the soak confirms the live tables stay bounded.
A 90-second smoke run: RSS 31.4 to 34 MiB, 126 tool calls, 3 permissions, no lost events. The 72 h run is a release-gate task for the owner's Mac and is not
recorded here.

## §11.3 checklist, item by item

| Item | Where it is enforced |
|---|---|
| Only `127.0.0.1:<port>` listens | `TestDaemonListensOnLoopbackOnly` (lsof on the daemon pid) |
| No Funnel; doctor fails otherwise | `internal/health`, `internal/platform/darwin/tailscale_test.go`, `cmd/vector/status_test.go` |
| Every route has a scope | `internal/api/matrix_test.go` (`TestRoutesMatchDocs`, `TestScopeMatrix`, `TestPublicRoutesAreExactlyThree`) |
| Decision endpoint rejections (401/403/422 `wrong_key`/bad signature/410/422/409) | `internal/auth`, `internal/api/action_test.go`, `test/e2e/permissions_test.go` |
| Revoked key rejected; audit verify still passes | `internal/api/matrix_test.go` (`TestRevokedDeviceCutsTokenImmediately`), `internal/audit`, `test/e2e/resilience_test.go` |
| Shim never prints anything but one valid decision or nothing | `internal/hookshim` (`FuzzShimStdin`), `internal/ipc` (`FuzzValidateHookOutput`), e2e daemon-killed-mid-hold |
| Redaction corpus | `internal/redact` (`FuzzString`, corpus tests) |
| APNs payload bytes carry no plaintext | `internal/apns`, `internal/notify` |
| Live Activity schema and 4 KB limit | `internal/liveactivity` |
| `destination` is only `"session"`, `setMode` only `acceptEdits` | `internal/ipc/output.go` validator and `TestPermissionUpdatesAreSessionScopedAndAcceptEditsOnly` (source guard, added in Phase 17) |
| Revoked device gets no pushes and its Live Activity ends | `internal/notify`, `internal/liveactivity` |
| iOS approval key fails closed; Keychain `ThisDeviceOnly` | `ios/Packages/VectorKit` (`SecureEnclaveSigner`, `SecretStorage`) and its Swift tests |
| Licences | `make licenses`; the app has no third-party dependencies |

## Fixed while hardening

* `internal/arbiter` `TestEndToEndAllowFromThePhone` was flaky: its replay re-signed a statement with a fresh `issued_at`, so when the clock crossed a
  second boundary the "identical" POST was a different body and got 422. The helper now reuses the signed statement, as the app does on a retry.

## Not done here

* The 72 h soak itself, the iPhone-side budgets and NSE timing (Phase 18, real device).
