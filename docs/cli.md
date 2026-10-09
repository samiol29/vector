# The `vector` command line (Phase 14)

One binary: hook shim, daemon and admin CLI. Every command uses the existing daemon, auth, audit and health code; none opens a shell or
accepts a command string. Errors go to stderr, results to stdout; `--json` exists where a machine reads the output (`status`, `doctor`,
`pair`).

## Exit codes

| Code | Meaning |
|---|---|
| 0 | success |
| 1 | the operation failed (or `doctor` found a failing check) |
| 2 | bad usage, or `config.toml` is missing or invalid |
| 3 | needs a running daemon and none is running (`status`, `checks reload`); for `daemon`: another daemon already runs on this data directory |
| 4 | verification ran and found a problem (`audit verify`, including a malformed export) |

## Commands

| Command | What it does |
|---|---|
| `vector daemon` | Runs the daemon in the foreground. Refuses a missing/invalid config (2) and a second instance (3). SIGTERM/SIGINT stop it gracefully (0), SIGHUP reloads `config.toml` atomically. Stale sockets are replaced; a non-socket at the socket path is never removed. |
| `vector install [--binary P] [--owner LOGIN]` | Data dir (0700), `config.toml` if absent (owner from the signed-in Tailscale login), hooks merged into `~/.claude/settings.json` (backup `settings.json.vector-backup-<ts>`), plaintext push keys moved into the Keychain, LaunchAgent written and bootstrapped, `tailscale serve --bg --https=443 http://127.0.0.1:7317`, then verifies the daemon is listening. Idempotent; re-running restarts the daemon so a replaced binary takes effect. Tailscale problems are reported as warnings and never stop the local daemon. |
| `vector uninstall [--purge]` | Unloads launchd, removes exactly the hook entries naming the installed binary, the LaunchAgent file (only if it is Vector's) and Vector's own Serve route. Keeps data and Keychain items unless `--purge`, which deletes only files Vector created (no recursion, symlinks never followed) and refuses a directory that does not look like a Vector data directory. Safe when nothing is installed. |
| `vector status [--json]` | Daemon, config, socket, API, launchd, hooks, Tailscale, APNs, devices, audit and every health component. Read-only; exit 3 when the daemon is not running. |
| `vector doctor [--json]` | Deeper checks with a fix for each failure: binary, data dir permissions, config, launchd, daemon, hooks (`disableAllHooks`), database integrity, audit signatures, Keychain round trip, plaintext secrets, APNs key self-test (and a request to Apple when `[apns]` is configured), Tailscale (service, connection, **standard control plane**, MagicDNS, HTTPS certificate, Serve, **Funnel must be off**). |
| `vector pair [--scopes a,b] [--no-qr] [--json]` | Issues a 5-minute single-use pairing code through the auth service (audited) and draws it as a QR code (`vector://pair?u=<https address>&c=<code>`, no key or token). |
| `vector rekey <device-id>` | Issues a code letting a paired device replace its approval key (spec's `pair --rekey-approval`). |
| `vector revoke [--reason T] <device-id>` | Revokes the device's keys, tokens, push registrations and push key (spec's `devices revoke`). New requests are refused at once. |
| `vector apns import --env production\|sandbox [--keep] AuthKey_X.p8` | Validates the key (P-256, signs a test token), stores it in the Keychain only, audits the import (no key material), deletes the file unless `--keep`, and tells a running daemon to pick it up. Needs an `[apns]` section whose key id matches the file name. |
| `vector audit export [--since 30d] [--out F]` | JSONL with header, trailer count and SHA-256. `--out` never overwrites. |
| `vector audit verify [FILE\|-]` | Verifies an export (modified, removed, inserted or reordered rows, signatures) or, with no file, the stored trail. |
| `vector checks reload` | Validates `config.toml` locally, signals the daemon (SIGHUP) and reports the daemon's own audited result. A rejected reload leaves the active configuration unchanged. |

## Secrets

Secrets live only in the login Keychain (service `dev.vector.daemon`, suffixed per data directory when `VECTOR_HOME` is not the default).
They travel to `/usr/bin/security` on stdin, hex-encoded, never in argv. They never appear in `config.toml`, `settings.json`, the plist,
logs, audit rows or command output. The Phase 13 `<home>/secrets` files are migrated explicitly by `vector install` and then deleted;
`doctor` fails while any remain.

## Subprocess rules

Only fixed executables run: `/bin/launchctl`, `/usr/bin/security`, and `tailscale` from `/usr/local/bin`, `/opt/homebrew/bin` or the
app bundle (never via PATH). Arguments are vectors; each call has a timeout, bounded output, cancellation and a minimal environment.

## Tailscale and health

Healthy = connected, standard control plane, Serve points at Vector's loopback listener, certificate available. Degraded = disconnected,
Serve missing, certificate unavailable, probe failing, non-standard control plane. Unavailable = tailscale missing, service down or Funnel
on. None of these affects hooks, storage, git, checks or permissions. Vector never enables Funnel and never replaces a different handler at
`https://<host>/`.

## Troubleshooting

- **macOS asks whether `vector` may access your Desktop/Documents folder**: the daemon reads project directories. Allow it (or grant Full
  Disk Access). Until answered, transcript discovery skips those folders after a 2 s timeout; startup is not blocked.
- **`doctor`: control plane**: `tailscale up --login-server=https://controlplane.tailscale.com --reset`.
- **`doctor`: https cert**: enable HTTPS certificates in the Tailscale admin console.
- **Daemon not starting under launchd**: `~/Library/Logs/Vector/daemon.err.log`.
- **APNs**: on a free Apple Personal Team there is no `.p8`; leave `[apns]` out. Health reports APNs *unsupported* (normal) and nothing else
  is affected. With a paid account add `[apns]` and run `vector apns import`; no architecture change is needed.

## Pairing QR

`vector pair` draws the pairing payload `vector://pair?u=<https address>&c=<code>` as a QR code (an in-tree encoder, `internal/qr`;
decoded successfully by Apple's CoreImage across payload sizes). It carries the address and the one-time code only: never a key, token or
push secret. `--no-qr` suppresses it; `--json` includes the `uri`.
