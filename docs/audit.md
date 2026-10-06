# Audit (`internal/audit`)

One table, `audit_log`, never pruned (spec §7.6). Writers: the auth service (pairing, sessions, decisions accepted and rejected, admin actions, re-key, revoke, lockdown; decisions and admin rows carry the signed statement and signature), the API (refused requests: owner check, bearer, scope, rate limit; throttled), and the daemon (`config.reload` ok/error through `audit.Writer`, whose string values pass through the redactor). There is no second audit store.

## Export

`audit.Export` (the phase-14 CLI's `vector audit export --since 30d`) writes JSONL: a `header`, one `audit` line per row (oldest first, nothing skipped, nothing changed), and a `trailer` with the row count and a SHA-256 over every earlier byte. Rows that carry a signed statement also carry the public key that should verify it. Nothing is written to the log by exporting.

## Verification

* `audit.VerifyStore` (`vector audit verify`): every `permission_decisions` row's statement and signature are checked against its signing key, and the statement must name the same request, device, kind and key purpose as the row; signed admin rows are checked against the device's keys. Revoked keys are kept, so decisions made before a revocation still verify.
* `audit.VerifyExport`: format (header, line types, trailer, final newline, size limits), the trailer's count and digest (a removed, duplicated, reordered or edited row is detected), and every signed row's signature against the device's registered keys when a resolver is supplied. A row recorded as accepted whose signature fails is a failure; a row recording a rejected attempt is expected not to verify and is only counted. Without a resolver only the embedded key can be used, which proves internal consistency but not authenticity: a forger can supply their own key; always verify against the device's keys (`audit.StoreKeys`).
