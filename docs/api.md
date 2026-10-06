# Vector API and wire protocols

Source of truth for the iPhone app and every other client. Normative design: `docs/vector-spec.md` §5.3, §7.3.1, §10, §14. Every JSON shape named here (`Snapshot`, `Permission`, `DecisionRequest`, …) is defined once in `schema/vector.schema.json`; Go (`internal/contract`) and Swift (`VectorKit/Models/Contract.generated.swift`) are generated from it (`make contracts`), and `schema/examples/` is exercised by both languages' conformance tests. If this document and the schema disagree, the schema wins.

## 1. Conventions

- Base URL `https://<mac>.<tailnet>.ts.net/api/v1`; the daemon itself listens on `127.0.0.1:7317` only and is reached through `tailscale serve`. No cookies.
- JSON, UTF-8, `snake_case` keys. Request bodies are limited to 64 KiB (`413`, code `bad_request`, when exceeded; the spec's error table has no 413 row, and the code stays inside the closed `ErrorCode` set). Handlers time out after 15 s; only `/stream` is long-lived.
- **Timestamps** are strings, always UTC with millisecond precision: `2026-10-05T08:41:02.113Z`. Decoders must also accept RFC 3339 without fractions or with an offset. Storage uses unix milliseconds; the wire never does, except `issued_at` in signed statements (unix **seconds**).
- **Unknown keys are ignored. Unknown enum values must be tolerated** (the Swift enums carry an `unrecognized(String)` case). Unknown event `type`s are ignored.
- **Arrays are never null**: an empty list is `[]`. Optional members are omitted, not sent as `null`, unless the schema marks them nullable and required.
- `Authorization: Bearer <access token>` on every request except `/auth/pair`, `/auth/challenge`, `/auth/session`.
- `Idempotency-Key: <opaque string, ≤ 128 chars>` is required on `POST /permissions/{id}/decision` and `POST /checks/{check_id}/run`. A replay with the same key and body returns the original response; the same key with a different body is `422 invalid`.
- Every request arriving through `tailscale serve` must carry `Tailscale-User-Login` equal to the configured `owner_login` (else `403 forbidden`). Loopback requests without that header are rejected (dev mode, §18.2, excepted).

### Errors

```json
{"error":{"code":"conflict","message":"request already delivered","current":{...}}}
```

(`ErrorResponse`.) `current` carries the authoritative current state for `conflict` (the `Permission`) so the app can show what actually happened.

| HTTP | `code` | When |
|---|---|---|
| 400 | `bad_request` | malformed JSON / missing fields |
| 401 | `unauthorized` | missing, expired or revoked bearer token |
| 403 | `forbidden` | owner check failed, or the device lacks the route's scope |
| 404 | `not_found` | |
| 409 | `conflict` | request already resolved (CAS lost), idempotent replay mismatch on state |
| 410 | `gone` / `challenge_expired` | challenge expired, used, or the request expired |
| 422 | `wrong_key`, `bad_signature`, `clock`, `input_changed`, `invalid` | signed-statement validation (§7.3.1 step 5) |
| 429 | `rate_limited` | 60 req/min per device; 10 decisions/min; 10 challenges/min |
| 503 | `unavailable` | storage degraded (reads serve the last snapshot) |
| 500 | `internal` | |

## 2. Authentication (§10.1, §11.2)

| Method · path | Body → response | Notes |
|---|---|---|
| `POST /auth/pair` | `PairRequest` → `PairResponse` | pairing code is 10 chars, 5 minutes, single use, shown only by `vector pair`. Each proof signs the UTF-8 bytes `"vector-pair-v1\|" + code + "\|" + sha256hex(device_pub_x963 ‖ approval_pub_x963)` with its own key (DER ECDSA, base64). `push_key` is returned once. |
| `POST /auth/challenge` | `ChallengeRequest` (`purpose: "session"`) → `Challenge` | 60 s lifetime; rate-limited per device and IP |
| `POST /auth/session` | `SessionRequest` → `SessionResponse` | signature (device key) over `"vector-session-v1\|" + device_id + "\|" + challenge + "\|" + issued_at`; token lives 15 minutes; no refresh token |
| `POST /auth/rekey-approval` | `RekeyRequest` → `Ack` | bearer + rekey code from `vector pair --rekey-approval`; revokes the old approval key |
| `POST /auth/logout` | — → `Ack` | revokes the current token |
| `GET /auth/me` | → `Me` | |

Public keys are base64 of the 65-byte X9.63 uncompressed point; signatures are base64 DER ECDSA P-256 over SHA-256 of the message bytes. The server accepts high-S signatures (the Secure Enclave produces them; observed 48 of 100).

## 3. Read endpoints (scope `observe`) (§10.2)

| Path | Returns |
|---|---|
| `GET /snapshot` | `Snapshot` (sessions non-ended + ended in the last 24 h, pending permissions, health, `last_seq`) |
| `GET /sessions?status=&project=&cursor=` | `SessionList` |
| `GET /sessions/{id}` | `SessionDetail` |
| `GET /sessions/{id}/events?before_seq=&limit=` | `EventList` |
| `GET /events?type=&project=&before_seq=&limit=` | `EventList` |
| `GET /permissions?state=pending\|recent` | `PermissionList` |
| `GET /permissions/{id}` | `PermissionDetail`; for a pending request and a device with `approve` scope it includes a fresh single-use decision `challenge` (32 random bytes, base64url, expires at `min(request.expires_at, now + 90 s)`) |
| `GET /audit?before=&limit=&kind=` | `AuditList` with signature verification status |
| `GET /projects`, `GET /projects/{id}` | `ProjectList`, `ProjectDetail` |
| `GET /checks/{check_id}/runs` | `CheckRunList` |
| `GET /settings` | `SettingsView` |
| `GET /health` | `Health` (with the additive `components` map: `healthy\|degraded\|unavailable\|unsupported` per subsystem, `docs/health.md`) |
| `GET /stream` | SSE (§5) |

## 4. Action endpoints (§10.3)

| Path | Scope | Signature | Body → response |
|---|---|---|---|
| `POST /permissions/{id}/decision` | approve | deny kinds: device **or** approval key; allow kinds: approval key (Face ID) | `DecisionRequest` → `DecisionResult` |
| `POST /checks/{check_id}/run` | checks | none | `{}` → `RunCheckResponse` (only `remote_trigger` checks defined in Mac config) |
| `POST /checks/runs/{id}/cancel` | checks | none | → `Ack` |
| `POST /admin/challenge` | admin | — | `AdminChallengeRequest` → `Challenge` |
| `PUT /projects/{id}/settings` | admin | approval key, `vector.admin` | `ProjectSettingsRequest` → `Project` |
| `PUT /settings/notifications` | admin | none | `NotificationSettings` → `NotificationSettings` |
| `PUT /settings/privacy` | admin | approval key, `vector.admin` | `PrivacySettingsRequest` → `PrivacySettings` |
| `POST`/`DELETE /push/apns` | observe | none | `PushAPNsRequest` → `Ack` (route `apns` only) |
| `POST`/`DELETE /push/live-activity` | observe | none | `PushLiveActivityRequest` → `Ack` (route `apns` only) |
| `PUT /push/capabilities` | observe | none | `Capabilities` → `Ack`; the daemon derives the alert route from it (§0.1) |
| `GET /devices` | admin | none | → `DeviceList` |
| `DELETE /devices/{id}` | admin | approval key, `vector.admin` | `AdminActionRequest` (`statement`, `signature`) → `Ack` |

`AdminActionRequest` is the one additive schema type Phase 7 introduced: the spec lists `DELETE /devices/{id}` as a signed action but defines no body for the statement it needs. Everything else already existed in the schema.

There is no endpoint that accepts a command string, a prompt, a mode name other than the one inside `allow_accept_edits`, a file path to read, or a rule destination.

### 4.1 Signed decisions (§7.3.1)

The statement is a UTF-8 JSON document (`DecisionStatement`); **the exact bytes are what is signed**, and the server parses the signed bytes, so no canonicalisation exists. On the wire it is base64url (no padding) in `DecisionRequest.statement`; the signature is base64 DER.

Server checks, in order: bearer valid and belongs to `device_id` (401) → device has `approve` scope (403) → `key` allowed for `kind` (422 `wrong_key`: deny kinds accept `device` or `approval`, every allow kind requires `approval`) → signature verifies against that device's stored key for that purpose (422 `bad_signature`) → `typ`, `v`, `request_id`, `kind` match URL and body (422 `invalid`) → challenge exists, belongs to this device and request, unused, unexpired (410 `challenge_expired`) → `issued_at` within ±120 s (422 `clock`) → `input_hash` equals the stored hash (422 `input_changed`) → `note_sha256` matches the note (422 `invalid`) → arbiter compare-and-set (409 `conflict` if already resolved). The challenge is consumed in the same transaction as the decision.

Decision kinds and what they send to Claude Code are in spec §7.3. `allow_session_rule` is only offered when `permission_suggestions` contains an `addRules` entry (`Permission.offered`); `allow_accept_edits` only when the observed mode is `default` and the tool is edit-type; the server rejects any other mode with 422.

The decision response says **delivered**, never "allowed": the native prompt may have been answered first (spec §7.2, §7.4). `Permission.outcome` is filled in later by correlation with `PostToolUse`/`PostToolUseFailure`.

### 4.2 Signed admin actions (`vector.admin`)

`AdminStatement` is signed with the approval key over a challenge obtained from `POST /admin/challenge` (`purpose: admin`, bound to `action` and `target`).

| Endpoint | `action` | `target` | `params_sha256` input |
|---|---|---|---|
| `PUT /projects/{id}/settings` | `project.settings` | project id | the `settings` member |
| `PUT /settings/privacy` | `settings.privacy` | `privacy` | the `settings` member |
| `DELETE /devices/{id}` | `device.revoke` | device id | `{}` |

`params_sha256` is `sha256:` + lowercase hex of the **canonical JSON** of that value: UTF-8, object members sorted by key (Unicode code point order), no insignificant whitespace, strings escaped only where RFC 8259 requires, numbers as plain decimal integers (floats are not used in settings), `true`/`false`/`null` literals. Go and Swift implement the same ~40-line canonicaliser and share test vectors (`test/fixtures/statements`).

## 5. Event stream (§10.4)

```
GET /api/v1/stream            Authorization: Bearer <token>
Last-Event-ID: 18230          (or ?since=18230)

retry: 3000
id: 18231
event: ev
data: {EventEnvelope}

event: hb                      every 15 s, no id
data: {"t":"2026-10-05T08:41:17.000Z","last_seq":18232}        (StreamHeartbeat)

event: reset                   since < oldest retained seq, or > last_seq
data: {"reason":"gap","last_seq":18232}                         (StreamReset) → refetch /snapshot, resume from last_seq

event: auth                    access token expired mid-stream; the server then closes
```

Read-only by construction: the handler parses no request body and dispatches no commands. At most 4 concurrent streams per device (a fifth gets `429 rate_limited` with `Retry-After`). **A sleeping Mac does not error the connection** (OBSERVED): the stream stalls and then catches up, so clients must detect staleness with a heartbeat timer (`live` < 20 s since last `hb`, `stale` at 45 s), not from transport errors. The stream is held only while the app is in the foreground.

## 6. Hook ↔ daemon socket (§10.5, §5.3)

NDJSON over a Unix socket (mode 0600, directory 0700, same-UID peers only), one frame per line, **1 MiB maximum per line**, protocol version `"v":1`. The socket path must be ≤ 100 bytes (macOS limit is 104).

| Direction | Frame | Shape |
|---|---|---|
| shim → daemon | `hook` (one-way) | `IPCFrame` with `event`, `raw` (the hook's stdin object), `shim_ts`, `shim_mono`, `ppid`, `ppid_start`, `bridge_session_id`, `claude_code_remote`, `truncated` |
| shim → daemon | `permission_request` | same shape; the daemon answers with one `permission_ack` then exactly one `permission_response` |
| shim → daemon | `ping` | `{"v":1,"type":"ping"}` → `pong` |
| daemon → shim | `permission_ack` | `{"v":1,"type":"permission_ack","hold_seconds":60}`: the shim bounds its wait to `hold_seconds + 5 s`, hard cap 125 s (spec §5.3). **Clarification of §10.5:** the spec says the shim's deadline is "server-provided hold + 5 s" but lists no frame that carries the hold; this ack is that frame. A daemon that sends no ack is tolerated: the shim then waits at most the hard cap. |
| daemon → shim | `permission_response` | `{"v":1,"type":"permission_response","output":{…}}`; `output` omitted = no decision (native prompt) |

An unknown `v`, a malformed or oversize frame, or a non-same-UID peer: the daemon logs and closes; the shim treats any close as "no decision" and exits 0. Frames are never redacted by the shim; redaction happens in the daemon before anything is stored.

### 6.1 Spool (daemon down)

When the socket cannot be reached within 50 ms the shim appends the frame (one line, one `write`) to `<home>/spool/<yyyymmdd>.jsonl` (dir 0700, file 0600) and exits 0. Appends take `flock(LOCK_SH)` (non-blocking, 20 ms budget) and re-check that the open file is still the file at the path; replay takes `LOCK_EX`, delivers every frame in file order, and **deletes the file while still holding the lock**, so a frame can never be appended to an already-deleted file. A shim that cannot get the shared lock in time writes to a private `<yyyymmdd>.<pid>.jsonl` instead, which the next replay picks up. A failed replay rewrites the file with only the undelivered frames (no loss, no repeats); torn, malformed or oversize lines are skipped and counted. `PermissionRequest` frames are never spooled: a decision replayed later is meaningless, so a daemon-down permission request simply yields no decision.

### 6.2 What the shim may print

Only one thing ever reaches stdout: a `permission_response.output` that passes `ipc.ValidateHookOutput`, compacted and written with a single `write`. The validator (run by the daemon before sending and again by the shim before printing) accepts exactly the five decisions of spec §7.3: `hookSpecificOutput.hookEventName = "PermissionRequest"` with `decision.behavior` `allow` or `deny`; `interrupt` only on deny; `updatedPermissions` only on allow, every entry with `destination: "session"`, `setMode` only to `acceptEdits`, `addRules` only allow rules; no `updatedInput`, no other keys. Anything else prints nothing, which means the native prompt. The shim never writes to stderr (diagnostics go to `$VECTOR_HOME/logs/shim.log` when `VECTOR_DEBUG=1`) and never exits non-zero.

## 7. Versioning

- Event envelope: `schema: "vector.event/1"`; `data` shapes are versioned by type name (`tool.started.v2`).
- Socket: `v: 1`. API: `/api/v1`; additive changes only within v1 (new optional members, new enum values, new event types).
- Generated files are checked in; `make contracts-check` (part of `make test` and CI) fails if they are stale.

## 8. Implementation notes (Phase 7, `internal/api`)

**Request pipeline.** Owner check (loopback peer + `Tailscale-User-Login`, every request including unknown paths) → per-IP limits for the three public routes → 64 KiB body cap → bearer → per-device limit (60/min) → the route's scope → handler. The scope of every route lives in one table (`routes.go`); `TestRoutesMatchDocs` fails if that table and the tables above disagree, and `TestScopeMatrix` drives every route with a device holding exactly one scope. Unknown paths answer `404 not_found`, a known path with the wrong method `405` with `Allow`.

**Throttling and audit of refusals.** Besides the per-device limits of §1: pairing 10/min and session 20/min per address, 30 failed bearer attempts/min per address (token guessing), challenges 10/min per device *and* per address. Every refused request (owner check, bearer, scope, rate limit) is audited (`api.owner_check`, `api.unauthorized`, `api.scope_denied`, `api.rate_limited`); writes are throttled to 120 rows/min so probing cannot grow the audit table, and the next row written carries `suppressed_before`. Decisions and admin actions are audited by `internal/auth` for accepted and rejected attempts alike, with the signed statement and signature in `detail`; `GET /audit` re-verifies those signatures against the device's stored keys on every read (`signature_status`).

**Idempotency.** `POST /permissions/{id}/decision` keeps its key in `permission_decisions` (survives restarts; a replay returns the current `Permission`). `POST /checks/{check_id}/run` keeps `(device, check, key) → response` for 10 minutes in a 1024-entry in-memory cache; a restart forgets it, and the runner's own "already running" check (`409`) is the backstop.

**Stream.** The broker holds no event queue. `Publish` only wakes streams; each stream reads from the database in sequence order from its own cursor (200 events per read), so ordering, resume and replay all come from one source and a subscriber can neither lose, reorder nor duplicate an event. Interpretations of §10.4: a resume cursor is honoured when every event after it is still retained (`since ≥ oldest − 1`), is current (`since ≤ last_seq`) and is at most 5000 events behind; otherwise the server sends `reset` (`reason: "gap"`) and closes, and the client refetches `GET /snapshot` and reconnects with its `last_seq`. A client that cannot accept a frame within 10 s is dropped. The token is re-validated every heartbeat and at its expiry (`event: auth`, then close); revocation, logout and shutdown close streams immediately. The daemon must call `Broker.DisconnectAll()` before `http.Server.Shutdown`, because an SSE connection never idles out.

**Wiring (phase 13, `docs/daemon.md`).** The API is wired to them through interfaces so nothing here is stubbed: `Arbiter` (implemented by `internal/arbiter`, `docs/arbiter.md`; the auth service runs its compare-and-set inside the verification transaction), `CheckRunner` (phase 11), `Emitter` (`ingest.Emitter`), `SettingsStore` (phase 13 supplies the config-backed store; `NewMemorySettings` holds the defaults), `HealthSource` (phase 13: presence, Tailscale, Claude install, APNs), `CapabilitySink` and the `AlertRoute` hook (phase 12). With no arbiter or runner configured the corresponding routes answer `503 unavailable`; they never pretend to act.
