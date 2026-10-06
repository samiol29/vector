# Health (`internal/health`, `GET /health`)

`GET /health` (scope `observe`, owner and bearer checks as for every route) returns the fixed `Health` document of spec §14 plus `components`: one entry per subsystem with a state and a short detail. States:

| State | Meaning |
|---|---|
| `healthy` | working |
| `degraded` | working with a problem the owner should know about (hooks missing, last reload failed, pruner behind, git unreadable in some repository, notifications failing) |
| `unavailable` | not working (store writes failing, hook socket down, Funnel on, APNs key rejected) |
| `unsupported` | a capability this installation cannot have. **APNs and remote Live Activity on the free Apple Personal Team** (spec §0.1); never a failure, and it does not set `degraded` |

`degraded: true` at the top level means some component is degraded or unavailable; unsupported ones do not count.

Components: `store`, `presence`, `hooks`, `ipc`, `api`, `sse`, `sessions`, `git`, `gh` (healthy and "not used" unless a project tracks pull requests; a `gh` problem never makes local git degraded), `checks`, `notifications`, `apns`, `live_activity`, `config`, `audit`, `devices`, `permissions`, `retention`, `tailscale`. The daemon, mac, tailscale, claude, sessions and push blocks are filled as in §14 (presence state and HID idle, `pmset` AC state, spool backlog, hook installation read from `~/.claude/settings.json` hook entries only, APNs and Live Activity state, failures in 24 h).

Until the installer exists (phase 14) `hooks` and `tailscale` are reported degraded ("not probed" / "serve not configured"): that is the truth, not an error.

**What health never contains:** tokens, keys, pairing codes, challenges, APNs key material, notification payloads, transcript text or command output. Details are counts, states and fixed phrases; the one free-text field (a configuration error) is redacted and capped at 200 characters; a test searches the whole document for a seeded secret.
