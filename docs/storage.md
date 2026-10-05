# Storage (internal/store)

SQLite in WAL mode through the pure-Go `modernc.org/sqlite` driver. Schema: migration `0001_init.sql`, extracted verbatim from spec §8. Migrations are embedded, forward-only and checksummed (an edited applied migration, or a database newer than the binary, refuses to open).

## Connections

| | Package | Rules |
|---|---|---|
| One write connection | `internal/store/writer` (the only package that opens it; `archtest` enforces this) | a single goroutine runs every job; `_txlock=immediate` |
| Read pool (default 4) | `internal/store` | `mode=ro` + `query_only`; a write through it fails |

Jobs are batched into one transaction (≤ 50 jobs or 20 ms after the first), each in its own savepoint, so a failing job rolls back alone and callers get their result only after the commit. `DoNow` skips the batch window for latency-sensitive writes (permission decisions). Repositories are stateless values taking a `Querier`, so the same query runs on a read connection or inside a writer job.

## Degraded mode (spec §15 "Database unavailable")

`SQLITE_FULL`, `SQLITE_IOERR`, `SQLITE_CORRUPT/NOTADB`, `SQLITE_READONLY` and `SQLITE_CANTOPEN` put the writer in a degraded state: submissions fail fast with `ErrDegraded` (the arbiter treats this as hold = 0, events go to the spool, the API returns 503 for writes), reads keep working, and a probe retries a real write every 30 s (configurable). SQLite rolls the whole transaction back on `SQLITE_FULL`, so a batch that hit one is failed as a whole: no caller is told "committed" for work that was lost. Constraint violations are ordinary errors and never degrade the writer.

A *corrupt* state never clears by itself. On open, a file that fails `quick_check` (or is not a database) is renamed to `vector.db.corrupt-<UTC>` (with its `-wal`/`-shm`), its `audit_log` is exported best-effort to `…audit.jsonl`, and a fresh database is created (`Store.Recovered()` reports it so the daemon can emit an event). At runtime the hourly `quick_check` marks the store corrupt and `RecoverFromCorruption` performs the same swap.

## Retention (spec §8)

Hourly, in batches (one writer job per batch): events 30 d, raw hook frames 72 h, check runs 90 d *or* the newest 200 per check, notifications 30 d, challenges/tokens/pairing codes 24 h after expiry, invalidated APNs registrations 30 d, ended live activities 30 d, ended sessions 180 d. Never pruned: `audit_log`, `permission_requests`, `permission_decisions`, `device_keys` (revoked keys stay so old signatures remain verifiable), and challenges referenced by a decision.

**Interpretation of two spec lines that conflict.** §8 says ended sessions are deleted after 180 days *and* that `permission_*` rows are kept forever, but `permission_requests.session_id` is a foreign key to `sessions`. Resolution: such a session keeps its row (a tombstone) while its events, subagents and mode observations are deleted; sessions without permission records are deleted entirely. The smallest change that satisfies both statements.

## Time and ids

IDs are ULIDs; times are unix milliseconds in the database and `contract.Time` (UTC, millisecond RFC 3339) on the wire. `events.seq` is `AUTOINCREMENT`, so the SSE cursor never goes backwards, even after pruning.
