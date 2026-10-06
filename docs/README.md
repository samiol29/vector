# Vector

Vector is a single-user, self-hosted companion to Claude Code on one Mac. A Go daemon collects hook events from every local Claude Code session, Git state and configured check results into SQLite; a native SwiftUI iPhone app, reachable only over your tailnet, shows all sessions, a global activity feed, Git and check health, an audit log, and an inbox of permission requests you can answer with a Face-ID-gated, server-verified signature while you are away from the Mac.

**What it is not.** Vector is not a second Claude Code client. It never sends prompts, never reads or streams conversation text, never runs arbitrary commands, never injects keystrokes or captures the screen, and never changes a session's permission mode except the single supported "Allow and switch to Accept Edits" inside a decision. Claude Code Remote Control remains the place to read and steer conversations; Vector links into it.

**Free Apple Personal Team.** The iPhone app is built and signed with a free Personal Team. APNs, Time Sensitive notifications, remote Live Activity updates and the Notification Service Extension are unavailable on that tier (observed in Phase 0), so they exist as dormant, tested capabilities that switch on if you later enrol in the paid program. On the free tier alerts are local notifications while the app is open; Claude's own Remote Control push is the alert when it is closed. See spec §0.1.

## Layout

| Path | Contents |
|---|---|
| `cmd/vector` | the single binary: `vector hook`, `vector daemon`, admin CLI |
| `internal/` | Go packages (module boundaries enforced by `internal/archtest`) |
| `schema/` | **JSON schema, the source of truth for every Go↔Swift contract**, plus shared examples |
| `ios/Packages/VectorKit` | Swift package: generated models, API/SSE clients, crypto, snapshot store |
| `docs/` | specification, API, event registry, verification results |
| `test/fixtures` | redacted real Claude Code hook payloads and real Secure Enclave signatures from Phase 0 |
| `spike/phase0` | throwaway Phase 0 verification tooling (kept for reference and regression fixtures) |

## Working on it

```
make test            # contracts-check + go test -race ./... + swift test (VectorKit)
make lint            # golangci-lint, swiftformat --lint, swiftlint --strict
make contracts       # regenerate Go + Swift contract types and examples from schema/
make licenses vuln   # dependency licence allowlist; govulncheck
```

Edit `schema/vector.schema.json`, run `make contracts`, commit the regenerated files. CI fails if they are stale.

Documents: [vector-spec.md](vector-spec.md) (locked architecture), [api.md](api.md), [arbiter.md](arbiter.md), [git.md](git.md), [checks.md](checks.md), [notifications.md](notifications.md), [config.md](config.md), [health.md](health.md), [audit.md](audit.md), [daemon.md](daemon.md), [presence.md](presence.md), [events.md](events.md), [verification.md](verification.md).
