# Naming normalisation: Mission Control → Vector (APPLIED to docs/vector-spec.md; implementation code not yet written)

Script: `tools/rename_to_vector.py` (dry run by default; `--apply` rewrites). Dry run on `docs/vector-spec.md`: 199 replacements, 0 residual `mc`/`MC`/`Mission` tokens.

No technical reason prevents renaming the binary `mc` → `vector`: no `vector` executable exists in `/usr/local/bin`, `/opt/homebrew/bin` or Homebrew formulae on this Mac. (Datadog's observability tool is also called `vector`; if it is ever installed, `/usr/local/bin/vector` would collide, and `vector doctor` should warn.)

| Old | New |
|---|---|
| Claude Mission Control / Mission Control | Vector |
| binary `mc`, `/usr/local/bin/mc`, `cmd/mc/`, `dist/mc` | `vector`, `/usr/local/bin/vector`, `cmd/vector/`, `dist/vector` |
| `~/Library/Application Support/MissionControl`, `~/Library/Logs/MissionControl` | `…/Vector` |
| launchd label `dev.missioncontrol.daemon` | `dev.vector.daemon` |
| app targets `MissionControl*`, `MissionControlActivity`, `MCKit` | `Vector*`, `VectorActivity`, `VectorKit` |
| App Group / keychain group `…missioncontrol` | `…vector` |
| env `MC_*` | `VECTOR_*` |
| `mc://` URL scheme | `vector://` |
| socket `mc.sock`, marker `~/.mc-present`, `settings.json.mc-backup-*`, BG task `mc.refresh` | `vector.sock`, `~/.vector-present`, `settings.json.vector-backup-*`, `vector.refresh` |
| event schema `mc.event/1` | `vector.event/1` |
| signed-statement types `mc.decision`, `mc.admin` | `vector.decision`, `vector.admin` |
| domain-separation strings `mc-pair-v1`, `mc-session-v1`, `mc-push-v1` | `vector-pair-v1`, `vector-session-v1`, `vector-push-v1` |
| encrypted push envelope key `"mc"` | `"vector"` |

Wire identifiers are renamed too because nothing is implemented or deployed yet, so there is no compatibility cost; they are fixed from the first implementation commit on. The only spike artifact that contains an old wire string is the Secure Enclave test vectors (messages contain `mc.decision`); they only exercise signature mechanics.

Preserved unchanged: Claude Code hook event names, `claudehooks/2026-10` adapter id, Apple/Claude API identifiers, the bundle-id prefix (owner's choice), and historical text in `docs/verification.md` describing the Phase 0 spike.
