# The daemon (`internal/daemon`, `vector daemon`)

Composition only: it builds each subsystem once from the interfaces they define and wires them; lower packages never import it (`TestNothingImportsTheDaemonPackage`). No package-level state.

## Wiring

```
shim ─► ipc server ─► arbiter.Handler ─┬─ hooks ► ingest.Pipeline ► adapter ► sessions ► store ─┐
                                        └─ permission_request ► arbiter ──────────────────────────┤
                                                                                                   ▼
                             committed events ► fan ─┬─ api.Broker (SSE)   ┬─ gitc.Observe  ┬─ checks.Observe  ┬─ notify.Observe ─ liveactivity refresh
HTTP (loopback) ► api.Server ► auth / arbiter.ApplyDecision / checks.Run / settings / health / audit
```

* `ingest.Pipeline`: resolver `gitc.Collector`, tool events and status changes to the arbiter, events to the fan-out.
* `arbiter`: presence, `api.Server.Deliverable` as the alert-route source, `notify.Service` as its notifier; policy from `[approval]`.
* `checks.Runner`: the login environment captured once, `notify.Service` as its failure notifier, definitions from `[[project.check]]`.
* `notify` + `liveactivity`: sender is the `apns.Client` only when `[apns]` is configured; routes come from `notify.Router` (capabilities, registrations, APNs health, open streams); capabilities reach both. Free team: no client, nothing remote, the app renders local notifications from the stream.
* Settings: `config.Settings` (file + phone overlay); health: `health.Reporter`; audit: `audit.Writer`.
* Secrets: per-device push keys in `<home>/secrets` (0700/0600) through `auth.FileSecrets`, until the Keychain wrapper arrives with the installer (phase 14).

## Startup / shutdown

Start: config → directories → store → auth/audit → subsystems constructed → ingest running → checks `Recover` and `Reload` → restart recovery (§6.4: crash detection, pending requests released as `daemon_restart`, spool replay, liveness sweep, transcript-name backfill) → workers (presence, arbiter, liveness, git, live activity, wake detector, maintenance) → hook socket → loopback HTTP → ready. A failure at any step tears down what started. A second daemon on the same home fails at the socket and leaves the first alone.

Shutdown (reverse): `daemon.stopping` event → SSE streams closed, HTTP drained → held permission requests released to the native prompt → hook socket closed → checks (process groups killed), git, notifications → workers → arbiter → ingest drained → `clean_shutdown_at` → store closed. A request is never approved by shutdown.

SIGHUP reloads the configuration (`docs/config.md`); SIGINT/SIGTERM shut down.

## Deferred (phase 14)

launchd, install/uninstall and settings merge, `vector pair|rekey|revoke|doctor|audit|checks reload` as commands, Tailscale Serve deployment and its probe, the Keychain wrapper and `vector apns import`. The daemon exposes the functions they call (`Auth()`, `Reload`, `audit.Export`, `audit.Verify*`).

## Phase 14 additions

- One daemon per data directory: `<home>/vector.lock` is held with `flock` for the daemon's whole life (a crash never leaves it stale).
  A second `vector daemon` exits 3 before touching the database.
- Secrets come from an injected `auth.SecretStore`; `vector daemon` passes the macOS Keychain. APNs provider keys are read from it
  (`apns/<env>/<keyid>`) and re-read on SIGHUP.
- Tailscale health is probed through `internal/platform/darwin` (cached 15 s, 4 s per call) and can only change the `tailscale` component.
- See `docs/cli.md` for the commands.
