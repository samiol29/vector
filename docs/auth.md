# Authentication (`internal/auth`)

Implements spec §7.3.1, §10.1 and §11.2. Pure verification lives in `auth/devicekey`; the rest is a `Service` over the store.

| Package | Responsibility |
|---|---|
| `auth/devicekey` | X9.63 P-256 key parsing, DER ECDSA verify (high-S accepted: Apple's Secure Enclave emits it), message builders (`vector-pair-v1`, `vector-session-v1`, `vector-rekey-v1`), strict parsers for `vector.decision` / `vector.admin` (duplicate members, unknown members and trailing data rejected). No storage. |
| `auth/challenge` | 32 random bytes, base64url; only SHA-256 stored; bound to device, purpose and target. TTL ≤ 90 s. |
| `auth/tokens` | `vtk_` + 32 random bytes, 15 min, SHA-256 stored, no refresh; authentication requires the device to be unrevoked. |
| `auth/ratelimit` | Token buckets: 60 req/min and 10 decisions/min per device, 10 challenges/min per device and per IP. Applied by the API (Phase 7). |
| `auth` | `Service`: pairing, session, `Decide`, `Admin`, `RekeyApproval`, `RevokeDevice(Tx)`, `Lockdown`, audit. |

## Transaction discipline

Every state-changing call is one writer job. Its writes run under a savepoint. A verification failure (`*auth.Error`) **rolls the
savepoint back and then writes an audit row**, so:

* every rejected attempt is audited (`result` = `denied`, `bad_signature`, `challenge_expired`, `conflict`, `invalid`);
* a rejected attempt never burns a challenge or a pairing code;
* for `Decide` and `Admin` the arbiter / action callback runs inside the same job, so a decision that loses the compare-and-set
  (409) leaves its challenge usable.

Internal errors (`500`) abort the whole job and are not audited as auth results.

## Decision order (§7.3.1 step 5)

1. statement parses (422 `invalid`); device in statement = bearer's device (401); `approve` scope (403)
2. idempotency: same key and same bytes → original result; same key, anything else → 422
3. key allowed for kind: Allow kinds need the approval key (422 `wrong_key`)
4. signature against the device's **active** key for that purpose (422 `bad_signature`; a revoked key counts as missing)
5. `request_id` matches the URL (422); request exists (404)
6. challenge consumed: unknown/used/expired → 410 `challenge_expired`; bound elsewhere → 422
7. `issued_at` within ±120 s (422 `clock`)
8. `input_hash` equals the stored request's (422 `input_changed`)
9. `note_sha256` matches the note, ≤ 200 characters (422)
10. the arbiter's compare-and-set (409)

## Interpretations recorded

* **Algorithm label.** The schema's CHECK admits only `ecdsa-p256-sha256` (§8); that is what `device_keys.algorithm` holds.
* **Device-key access control** must be exactly `privateKeyUsage` and the approval key's must be `privateKeyUsage+biometryCurrentSet`
  (§11.2). Pairing is rejected otherwise: a non-gated "approval" key would defeat the Face ID guarantee, and a gated device key would
  break lock-screen Deny.
* **Unknown or revoked device challenges** are issued normally but with no device binding, so they can never verify and the
  endpoint does not reveal which device ids exist.
* **New pairing code burns every outstanding code**, re-key codes included. Issue a re-key code after any new pairing code.
* **Admin challenge target** is `"<action>:<target>"`; `params_sha256` is `sha256:` + hex of the canonical JSON (`canonjson`) of
  the request's parameters, so key order and whitespace do not matter.
* **Push key** (32 bytes) is generated at pairing and handed to a `SecretStore`; the daemon will use the macOS Keychain (Phase 13),
  tests use `MemSecrets`. Revocation deletes it.
* Events `device.paired` / `device.revoked` / `device.approval_rekeyed` (and `device.signature_rejected` for rejected decisions) are emitted by the API layer after these calls return (Phase 7, `docs/api.md` §8).
* `Verified.IdempotencyKey` carries the request's `Idempotency-Key` so the arbiter can store it on the decision row; `Service.RecordAttempt` audits requests the API refused before any auth operation ran.
* The signed statement and signature are written to the audit `detail` for rejected attempts as well as accepted ones (§7.6).

## Revocation

`RevokeDeviceTx` is the only revocation path (CLI, signed admin action, lockdown): device row, all keys (`device_revoked`), all
tokens, APNs registrations, push key. Historical decisions keep verifying offline: the key row is retained and each
`permission_decisions` row stores the exact signed statement and signature.
