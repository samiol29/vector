# Configuration (`internal/config`)

`config.toml` (spec §18.1) lives at `$VECTOR_CONFIG`, else `<home>/config.toml`; `<home>` is `$VECTOR_HOME`, else `~/Library/Application Support/Vector`. The Mac owns it: no API route edits it. Decoding is `github.com/BurntSushi/toml` (MIT).

## Keys

Exactly the keys of §18.1; **an unknown key, section or type is an error** (a typo must never silently become a default). Defaults are the example file's values.

| Key | Default | Rule |
|---|---|---|
| `owner_login` | — (required) | must equal `Tailscale-User-Login`; no whitespace |
| `listen` | `127.0.0.1:7317` | **loopback host:port only** (a hostname, `0.0.0.0` or a tailnet address is rejected); port 0 asks the OS (tests, simulator) |
| `public_host`, `mac_label` | — | host name; ≤ 64 characters (the Live Activity label) |
| `[approval]` `hold_seconds` / `hold_seconds_max` | 60 / 120 | 1–120, `hold ≤ max ≤ 120`; an explicit `0` is an error |
| `presence_idle_seconds` / `presence_marker` | 90 / `~/.vector-present` | 5–3600; absolute path |
| `never_remote` | `["Bash(git push *)", "Bash(sudo *)"]` | ≤ 64 patterns; an explicit `[]` stays empty |
| `[apns]` | absent | optional (absent on the free team = a normal state): `team_id` and Key IDs 10 characters, `bundle_id` reverse-DNS, at least one key id. The `.p8` is never in this file |
| `[notifications]` | 120 s, quiet hours off, permissions bypass quiet hours | `quiet_hours = "HH:MM-HH:MM"` (may wrap midnight) |
| `[live_activity]` | enabled; 30 / 300 / 360 / 600 / 300 s | `stale_after_seconds > heartbeat_seconds` |
| `[privacy]` | prompt preview 0, turn preview 200, labels `name`, retention 30 d | labels `name\|alias\|none`; retention 1–365 |
| `[[project]]` | — | `path` absolute (`~` expanded), `name` (default basename), `alias`, `pr_tracking`; duplicates rejected |
| `[[project.check]]` | — | validated by `internal/checks` (no shells, no relative executables, timeouts 1–3600 s; see `docs/checks.md`) |

Not in the spec, so not configurable: discovery roots, GitHub Enterprise hosts, a schedule for checks.

Environment (§18.2): `VECTOR_HOME`, `VECTOR_CONFIG`, `VECTOR_SOCKET` (≤ 100 bytes), `VECTOR_LOG_LEVEL`, `VECTOR_DEBUG`, `VECTOR_DEV_INSECURE_LOCAL=1` (refused in `-tags release` builds), `VECTOR_APNS_FAKE_URL` (compiled out of release builds; tests only).

## Validation and reload

`Parse` validates the **whole object** and reports every problem at once; a file with any problem yields no configuration. `Manager.Reload` (SIGHUP, and `vector checks reload` in phase 14) is: read → decode → validate → every subsystem `Prepare` → every subsystem `Commit` → swap. Any failure before the swap changes nothing; a failure while committing (the check runner mirrors definitions into the database, so it can fail) restores the previous configuration in every subsystem that had switched. The failure is kept for `GET /health` (`components.config`, `degraded`, with the redacted error and "the previous configuration is still active") and written to the audit log (`config.reload`, result `error`); the next good reload clears it.

Applied live: owner login (checked on every request), hold policy and `never_remote`, presence threshold and marker, check definitions (queued/running runs of removed or changed checks are cancelled), project display names, Live Activity timing, retention, the notification and privacy defaults. **Restart required** (reported by health, not applied): `listen`, `[apns]`.

## Phone-edited settings

`PUT /settings/notifications` and `PUT /settings/privacy` (the latter signed) are stored in `<home>/settings.json` (0600, atomic writes) and layered over the file's values; they survive reloads and restarts, and an invalid overlay is ignored and reported rather than trusted. Project settings changed from the phone live in the database, as before.
