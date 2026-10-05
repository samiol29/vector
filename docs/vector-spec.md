# Vector — Locked Architecture & Implementation Specification

Revision 2 (2026-10-05): primary mobile client changed from PWA to a native SwiftUI iOS app with APNs, ActivityKit Live Activities, WidgetKit and Secure Enclave device keys. Everything else is unchanged unless the native decision forced it. Every affected section is marked **· CHANGED (native iOS)** in its heading, and the full list is in §R.

Revision 3 (2026-10-05): Phase 0 verification results applied (`docs/verification.md`). The owner stays on the **free Apple Personal Team**, so the iPhone client is built around a capability model (§0.1) in which APNs, Time Sensitive, remote Live Activity updates and the Notification Service Extension are *optional capabilities*, not dependencies. Permission flow corrected to match observed Claude Code behaviour (head start, not first refusal; native-answer release; "delivered" terminology). Networking uses the standard Tailscale control plane. Product renamed Vector (CLI `vector`). Revision-3 changes are marked **· CHANGED (rev 3)** and listed in §R.

Status: LOCKED (architecture). Parameters marked `[E-n]` are tuned by the real-device experiments in §20; no experiment outcome changes the architecture, because every unknown has a pre-decided fallback written into this document.

Verification date: 2026-10-05. Claude Code docs read: Hooks reference, Permission modes, Remote Control. Apple docs read: ActivityKit (Displaying live data with Live Activities; Starting and updating Live Activities with ActivityKit push notifications), UserNotifications (Establishing a token-based connection to APNs; Modifying content in newly delivered notifications), CryptoKit `SecureEnclave.P256.Signing.PrivateKey`. Repos inspected: onikan27/claude-code-monitor, hoangsonww/Claude-Code-Agent-Monitor, ibrillantes/claude-code-plugin (Agentfy). Sources are listed in §24.

Evidence tags used throughout:

- **VERIFIED** — stated in current official docs or the actual repository.
- **OBSERVED** — confirmed on real hardware (none yet; §20 produces these).
- **INFERRED** — strong inference, not stated anywhere authoritative.
- **UNKNOWN** — not confirmed; has an experiment and a fallback.

---

## R. Revision log — sections changed by the native iOS decision

| Section | What changed | Why |
|---|---|---|
| §0 | New finding 5: native iOS costs and the plaintext-to-Apple boundary of Live Activities | Consequences the owner must know before building |
| §1 | Rows rewritten: PWA vs native, APNs, Security model, Notifications, Future extensibility; new rows: Live Activities, Widgets, Device keys, Distribution | Decision reversal |
| §2.4 | U8/U9 rewritten; U11–U14 added (Live Activity budget, push-to-start, lock-screen Deny timing, Claude app universal link) | New platform unknowns |
| §3 | Product definition and scope list now name the native app, Live Activity, Lock Screen widget, audit screen | — |
| §4 | Diagram and locked stack: SwiftUI app + widget extension + notification service extension; APNs sender in daemon; Go deps changed | — |
| §6.3, §6.4 (wording), §7.1, §7.2 (hold condition), §7.3, §7.5, §7.6 | Hold condition now checks APNs registration + approval key; browser step-up window replaced by per-decision Secure Enclave signatures; Face ID gates the key, the server verifies the signature; lock-screen notification actions; audit stores signed statements | Native security model |
| §8 | Device/auth/push tables replaced; `audit_log.result` values updated: `device_keys`, `auth_challenges`, `access_tokens`, `apns_registrations`, `live_activities`; `permission_decisions` stores statement + signature; `notifications` gains APNs fields | Data model for native auth and APNs |
| §9.2 | Added `device.*` and `liveactivity.*` event types | — |
| §10 | Auth endpoints (challenge/session/pair/rekey), push registration endpoints, signed decision and admin bodies, audit read endpoint; cookie/WebAuthn/Web Push endpoints removed; SSE uses bearer token | — |
| §11 | Controls rewritten for bearer tokens + device-bound keys; CSRF/Origin controls removed for the native client; checklist updated | — |
| §13 | Rewritten: APNs alerts with encrypted payload decrypted by a Notification Service Extension; Live Activity remote updates; collapse IDs | Replaces Web Push |
| §14 | `push` health block now reports APNs and Live Activity state | — |
| §15 | New failure rows: APNs errors, biometry change, Live Activity dismissed/disabled, build/profile expiry, phone locked during hold | — |
| §16 | Rewritten as the SwiftUI app: targets, screens, Live Activity, widgets, notification actions, background behaviour | — |
| §17 | `web/` replaced by `ios/` (Xcode project + shared Swift package); Go packages `apns`, `liveactivity`, `auth/devicekey` | — |
| §18 | `[apns]` and `[live_activity]` config; Keychain import of the APNs key; install steps for the iPhone | — |
| §19 | Phases 6, 12, 14, 15 rewritten; new phase 15b (extensions) | — |
| §20 | Swift test layers; experiments E9–E11 replaced, E15–E17 added | — |
| §21 | Apple Developer Program agreement and Apple frameworks added; PWA/WebAuthn/Web Push libraries removed | — |
| §22 | Final statement updated | — |
| §23 | `docs/ios.md`, `docs/push.md` added | — |
| rev 3.1 (implementation start): §17 `Arbiter` interface (`OnNativeShown` → `OnNativeAnswered`, `OnShimClosed`) aligned with §7.2; §10.5 gains the `permission_ack` frame that carries the server-provided hold; §10.3/§10.4 field names fixed by `schema/vector.schema.json` | Contradictions found while implementing phase 1 | no behaviour change |
| rev 3: §0.1, §1 rows, §2.2, §2.4 (U1, U2, U8, U11, U12), §3, §5.3, §5.4, §6.1, §6.2, §7.2, §7.4, §8, §9.2, §13, §14, §15, §16, §18, §19, §20.2, §21, §22 | Capability model (free Personal Team baseline); head-start/native-answer/delivered permission semantics; bridge-id latch; compact lineage; internal SubagentStop filter; interrupt → idle; naming | Phase 0 results and owner decisions (free Personal Team, standard Tailscale control plane, Vector naming) |

Sections not listed (§2.1–§2.3, §5, §6.1, §6.2, §6.5, §7.4, §9.1, §9.3, §10.5, §12) are unchanged from revision 1, with one unrelated consistency fix: the §2.2 row for `SessionEnd` now says "sync, 2 s" to match §5.2 (revision 1 said async in the table and sync in §5.2; §5.2 was correct).

---

## 0. What changed after verification (read this first) · CHANGED (native iOS)

Five findings shape the product relative to both the original vision and the Grok review:

1. **Remote Control already does mobile permission approval and push.** Permission prompts from a Remote Control session appear in the Claude app for approval, and Claude Code has a "Push when actions required" setting that pushes permission prompts and questions to your phone (VERIFIED, Remote Control docs). Vector's permission feature therefore cannot be "the way to approve from the phone". Its justification is narrower: one inbox across every session (including sessions with Remote Control off), project/Git context next to the request, desk-presence routing, and an audit log you own.

2. **There is no supported way for an external process to change a session's permission mode at will.** Modes change via Shift+Tab, the IDE/desktop selectors, the Remote Control app dropdown, or as a side effect of answering a `PermissionRequest` (`updatedPermissions: [{type:"setMode", ...}]`) (VERIFIED). The Remote Control app itself only offers Manual, Accept edits and Plan, and cannot select Auto or Bypass (VERIFIED). `bypassPermissions` cannot be entered from a session that was not launched with it enabled (VERIFIED), and a hook's `setMode: bypassPermissions` has been reported as silently dropped since 2.1.110 (issue #49525; the docs now say the update is a no-op in several cases and bypass is never persisted). **Decision: Vector displays the real mode, never claims to control it in general, and only offers the one supported transition: "Allow and switch this session to Accept Edits" inside a permission decision.** There is no mode picker, no bypass button, nothing to safeguard because nothing dangerous is exposed.

3. **`PermissionRequest` is a real, decision-capable hook with a known failure contract.** Allow/deny via `hookSpecificOutput.decision.behavior`; exit code 2 is not honoured for this event; a timed-out or connection-failed hook renders no decision and the normal permission flow continues; in sessions that cannot prompt (background subagents in non-interactive mode) no decision means **deny** (all VERIFIED). The input carries `tool_name`, `tool_input`, `permission_mode`, `permission_suggestions`, but **no `tool_use_id`** (VERIFIED via docs changelog mirror). This fixes the bridge design (§7).

4. **Hooks carry enough identity for multi-session tracking without a registry API.** Every event carries `session_id`, `transcript_path`, `cwd`, usually `permission_mode`, and `agent_id`/`agent_type` inside subagents. `$CLAUDE_CODE_BRIDGE_SESSION_ID` holds the Remote Control session ID while RC is active (v2.1.199+). There is still no first-class session list API (VERIFIED by absence in docs; Grok was right).

5. **The native iOS client brings three costs that the PWA did not have. All three are accepted here and designed around.**
   - **The free Apple Personal Team cannot provide APNs, Time Sensitive, ActivityKit remote push or the NSE (OBSERVED, Phase 0: Apple refuses the profile; the device reports no `aps-environment`).** The owner has chosen to stay on the free team. The design therefore treats those as optional capabilities (§0.1): with the free team there is no remote delivery at all, and Claude Code Remote Control's own push is the closed-app alert path. Enrolling in the paid program later turns the capabilities on with no architectural change. Free provisioning also expires after 7 days (OBSERVED), so the phone build is re-signed and reinstalled weekly.
   - **(Route `apns` only.) APNs payloads pass through Apple in plaintext unless we encrypt them ourselves.** Alert notifications are therefore sent with a placeholder alert plus an AES-GCM ciphertext that a Notification Service Extension decrypts on the phone (the documented use case for that extension, VERIFIED). If decryption fails, the phone shows the placeholder, never the content.
   - **Live Activity content cannot be decrypted on device.** It is rendered by the widget extension directly from the push's `content-state` (VERIFIED: the system wakes the widget extension to render; the Live Activity sandbox has no network). Live Activity content is therefore limited to non-sensitive fields: counts, status codes, timestamps and a project label you choose (§13.3). Commands, paths, branches and file names never go into a Live Activity.

---

### 0.1 Capability model: the free Personal Team is the baseline · CHANGED (rev 3)

One codebase, no fork. The app detects what the signed build and the device actually allow and reports it (`PUT /push/capabilities`, §10.3); the daemon derives an **alert route** per device and everything downstream keys off that route, never off "paid" or "free".

| Capability | Free Personal Team (baseline) | Evidence | With paid program later |
|---|---|---|---|
| Secure Enclave device + approval keys, signed decisions | Available | OBSERVED (103/103 signatures verify in Go) | same |
| App Group, Keychain Sharing (wildcard group), widget extension | Available | OBSERVED | same |
| Local Live Activity (started/updated only by the running app) | Available | OBSERVED (rendered on the Lock Screen) | same, plus remote |
| Local notifications with category and Deny/Review actions | Available | OBSERVED (Deny runs in the background after Face ID unlock; device-key sign 23 ms) | same |
| BGAppRefresh | Opportunistic only | scheduled; firing unobserved | same |
| Push Notifications / APNs | **Unavailable** | OBSERVED (profile refused; no `aps-environment`) | enabled |
| Time Sensitive interruption level | **Unavailable** (`.active` used) | OBSERVED (`timeSensitiveSetting = notSupported`) | enabled |
| ActivityKit remote push / push-to-start | **Unavailable** | OBSERVED | enabled |
| Notification Service Extension | Builds; never invoked (needs remote push) | OBSERVED | enabled |

Alert routes (per device, computed by the daemon from the reported capabilities):

| Route | Condition | Delivers | Used for |
|---|---|---|---|
| `apns` | valid APNs alert registration, notifications authorised, APNs healthy | encrypted APNs alerts, remote Live Activity | everything in §13.1–§13.4 |
| `foreground` | app has an open authenticated stream with a heartbeat in the last 20 s | local notifications posted by the app from the stream; local Live Activity updates; in-app inbox | permission holds while the app is open; in-app alerts (§13.7) |
| `none` | neither | nothing | hold = 0; the native prompt and Remote Control's push are the only alerts |

**Closed-app alert path on the free team: Claude Code Remote Control's own "Push when actions required" (VERIFIED §2.3).** Vector sends nothing when the app is closed and never claims otherwise; Settings → Connection shows the capability state. Vector adds no third-party push, cloud relay, polling service or background-keepalive trick.

Everything marked *(route `apns`)* is built and tested against `fakeapns`, and dormant until a device reports that route. Nothing in the data model, API, auth or arbiter is specific to a tier, so paid enrolment later needs no architectural change.

## 1. Reconciliation table · CHANGED (native iOS)

Rows changed in revision 2 are marked †.

| Topic | Original vision | Grok recommendation | Decision | Reason |
|---|---|---|---|---|
| Remote Control | Primary interaction surface | Keep primary | **Keep primary. Vector deep-links into it** (`https://claude.ai/code/<bridge id>`) | Only official full-fidelity path; RC already covers chat, model, effort, mode dropdown, prompts. |
| Vector scope | Observability, sessions, status, notifications, controlled approval | Same, narrower | **Observability + approval inbox + Git/check health. No chat, no prompt sending, no mode picker, no shell.** | Everything else duplicates RC or widens attack surface. |
| Agentfy | Possible starting point | UX reference only | **Do not install, fork or depend on. Borrow its payload-minimisation policy as an idea; copy no code.** | Plugin is MIT but is a 1-file shell POSTer to their cloud; our shim does more and sends nothing off-machine. |
| Claude Code Monitor (onikan27) | Architecture reference | Strongest reference | **Reference only. Do not reuse its control features.** | MIT and well scoped, but its "permission navigation" sends keystrokes to the terminal and streams screen captures — a de facto remote shell, which this spec forbids. |
| hoangsonww monitor | Reference | Analytics ideas | **Reference only** | MIT, but huge surface (Electron, MCP server with 97 tools, Run Agent, remote SSH sync). Wrong shape for a phone-first personal tool. |
| Permission modes | UI exposes all six with control | Read + switch safe modes; bypass with confirmation | **Read-only display of the real mode + one supported switch (→ acceptEdits) piggybacked on an Allow. Never auto/bypass.** | No external mode API exists (VERIFIED). Mirroring RC's own restriction keeps Vector from being more permissive than Anthropic's own app. |
| Remote approvals | Allow Once / Allow / Deny on phone | Via PermissionRequest; test edge cases | **Hold-and-release bridge** (§7): Vector gets a **head start**: while you are away from the Mac it holds the hook for a bounded window so a signed phone decision can arrive. The native prompt (terminal + RC) is shown concurrently from the first millisecond (OBSERVED) and stays authoritative; a native answer always wins. | Never delays or blocks the native path; fails open to native, never fails open to "allow". · CHANGED (rev 3) |
| Multi-session | Required | Reconstruct from hooks/process/transcripts | **Hooks are the source of truth; PID liveness from the hook's parent process; transcript scan only for backfill on daemon start.** | Only hooks are a supported surface; transcripts are explicitly written async and may lag. |
| Git | Branch, dirty, files, commits, ahead/behind, conflicts, PR | Local git status | **Local `git status --porcelain=v2 --branch` with `GIT_OPTIONAL_LOCKS=0`; PR/CI via `gh` opt-in per project.** | Accurate, read-only, doesn't contend with Claude's own git ops. |
| Tests/builds | Tests, build, lint, typecheck, CI | Project scripts / CI webhooks | **Named checks defined only in the Mac-side config; phone can trigger a check by ID only; passive observation of Claude's own test runs.** | Running arbitrary commands from the phone would be a shell. |
| PWA vs native † | Open | PWA first, native only for Live Activities | **Native SwiftUI app is the only iPhone client.** A web client may be added later against the same API but is not part of this build. | Owner decision. Native gives APNs reliability, Live Activities, Lock Screen widgets, notification actions and Secure Enclave keys, none of which the PWA could do on iPhone 12 to the same standard. |
| Live Activities † | — | Later, if needed | **One aggregate Live Activity: local (started and updated by the running app) on the free team; started and updated remotely via ActivityKit push on route `apns`.** Stale-date signalling when updates stop. | Lock Screen status; the stale date is the Lock Screen "Mac not reporting" signal in both modes. · CHANGED (rev 3) |
| Widgets † | — | — | **One Lock Screen accessory widget and one small Home Screen widget, fed from an App Group snapshot.** | Always-available glance when no Live Activity is running. |
| Go vs Node | Open | Go or Node | **Go** | The hook shim runs on every hook event; a Go binary starts in a few ms, Node in tens of ms. One static binary, easy launchd. |
| SQLite | Open | SQLite | **SQLite (WAL), pure-Go driver, single writer goroutine** | Local, transactional, no server. |
| Tailscale | Preferred | Preferred | **Tailscale, with `tailscale serve` terminating HTTPS on the tailnet; daemon binds 127.0.0.1 only; Funnel forbidden.** | Valid TLS cert with zero inbound ports; the iPhone Tailscale app provides the tunnel. |
| APNs † | Open | APNs later, local first | **APNs is an optional capability (route `apns`).** Token-based (.p8 key), sent directly from the daemon over HTTP/2 when a device reports the route. No relay, no third-party push service. Alert content is end-to-end encrypted to the phone (§13.2). On the free Personal Team it is unavailable (OBSERVED) and route `foreground` applies (§0.1). | Only way to reach a closed native app; not obtainable on the free team. · CHANGED (rev 3) |
| WebSockets | Assumed | WebSocket | **SSE for the live stream; HTTPS POST for every action.** | The stream is read-only by construction (no inbound command channel); `Last-Event-ID` gives free resume. This makes monitor/control separation structural. |
| Transcript access | Not specified | Read for history, not control | **Never read transcript content. Only stat transcript files (mtime, size) for backfill/liveness hints.** | Privacy; transcripts are written async and RC already shows the conversation. |
| Control protocol | Hoped for | Don't invent | **None used.** Agent SDK control requests only exist for SDK-launched sessions; your sessions are interactive CLI sessions. | Don't design on surfaces that don't apply. |
| Hooks | Yes | Yes | **Command hooks, exec form, one Go binary (`vector hook`) for all events; only `PermissionRequest` is synchronous; all others `async: true`.** | Zero added latency to tool calls; daemon outages never surface as hook errors in your transcript. |
| Device keys † | — | — | **Two non-exportable Secure Enclave P-256 keys per phone: a device key (unlocked use) and an approval key gated by Face ID (`.biometryCurrentSet`). The server verifies ECDSA signatures; a local Face ID result is never trusted by itself.** | Cryptographic proof that the paired phone, with its enrolled face, approved this exact request. |
| Security model † | Private, audited | Capability separation | **Five layers: tailnet-only reachability, owner identity check, device-key-bound short-lived bearer tokens with scopes, per-decision Face-ID-gated signatures over the exact request, full audit with stored signatures.** Deny needs only the device key. | Asymmetric: the safe action is cheap, the risky action is gated by something the server can verify. |
| Public internet exposure | None | None | **None. `vector doctor` fails if Funnel is on or the daemon listens on a non-loopback address.** Outbound only: APNs. | — |
| Notifications † | Permission, completed, failed, disconnected, Mac unreachable | APNs/local | **Route `apns`: APNs alerts for permission needed, long turn completed, turn failed, session lost, check failed, daemon crash recovered. Route `foreground`: the same kinds as local notifications while the app is open. Closed app on the free team: Remote Control's own push.** "Mac unreachable" is a stale Live Activity and an in-app banner, never a push. | A sleeping or offline Mac cannot push, and we refuse a cloud watchdog. · CHANGED (rev 3) |
| Distribution † | — | — | **Personal build only: Xcode development build signed by the free Personal Team, re-signed and reinstalled at least every 7 days; TestFlight and production APNs only after paid enrolment.** No App Store listing. | Single user. The daemon records the APNs environment per token when route `apns` exists. · CHANGED (rev 3) |
| Future extensibility † | Required | Interfaces up front | **Versioned event envelope, adapter layer per Claude Code hook schema version, raw hook capture with 72 h retention, capability scopes, and a key-type field on signed statements so another client type (e.g. a web client using WebAuthn) can be added later without changing decision semantics.** | New hook events become new adapters; new clients become new key types. |

---

## 2. Verified capability register

### 2.1 Permission modes

| Mode (config value) | Exists | What it does | Changeable mid-session | External programmatic change | Under Remote Control app |
|---|---|---|---|---|---|
| `default` (UI "Manual") | VERIFIED | Reads only without asking | Yes (Shift+Tab, selectors) | Only via `setMode` in a PermissionRequest answer | Selectable |
| `acceptEdits` | VERIFIED | Reads, in-scope edits, common FS commands | Yes | Same | Selectable |
| `plan` | VERIFIED | Research/plan; edits blocked until plan approved | Yes | Same | Selectable |
| `auto` | VERIFIED | Classifier reviews actions; built-in default on recent versions; available on all plans with supported models | Yes | Same (Vector will not use it) | **Not selectable** |
| `dontAsk` | VERIFIED | Would-prompt → denied | Start flag only; never in cycle | — | Not offered |
| `bypassPermissions` | VERIFIED | Everything; isolated environments only | Only if session launched with it enabled | `setMode` to bypass reported dropped/no-op | **Not selectable** |

Mode is observable: `permission_mode` is a common input field on most hook events ("Manual" arrives as `"default"`) (VERIFIED). It is **not** pushed on change; Vector learns a Shift+Tab change at the next hook event. The UI therefore shows "Mode: Accept Edits · as of 14:02" (INFERRED consequence; E5 measures staleness).

### 2.2 Hook events Vector subscribes to

All VERIFIED as existing in the current Hooks reference. "Decision" = whether Vector uses the event's decision control (it only does for PermissionRequest).

| Event | Mode | Why Vector needs it | Key fields used |
|---|---|---|---|
| `SessionStart` | async | Session birth; `source` = startup/resume/clear/compact/fork | session_id, cwd, transcript_path, source, model?, session_title? |
| `SessionEnd` | sync, 2 s (see §5.2) | Session death; reason = clear/resume/logout/prompt_input_exit/other | reason |
| `UserPromptSubmit` | async | "Working" state. Also fires for scheduled tasks and background-subagent reports | prompt (length only by default) |
| `PreToolUse` | async | Current activity | tool_name, tool_input (minimised), tool_use_id, agent_id |
| `PostToolUse` | async | Tool success | tool_name, tool_use_id |
| `PostToolUseFailure` | async | Tool failure | tool_name, tool_use_id |
| `PermissionRequest` | **sync** | Approval bridge | tool_name, tool_input, permission_mode, permission_suggestions (no tool_use_id) |
| `PermissionDenied` | async | Auto-mode classifier denials | tool_name |
| `Notification` | async | `permission_prompt` (native dialog is up), `idle_prompt`, `agent_needs_input`, `elicitation_dialog`, `agent_completed` | notification type, message |
| `Stop` | async | Turn done | last_assistant_message (preview only) |
| `StopFailure` | async | Turn failed (rate_limit, overloaded, auth, billing, server_error, …) | error type |
| `SubagentStart` / `SubagentStop` | async | Subagent activity | agent_id, agent_type. **`SubagentStop` with empty `agent_type` and no matching `SubagentStart` is an internal once-per-turn event (OBSERVED); the adapter drops it and never reads or stores its `last_assistant_message`.** · CHANGED (rev 3) |
| `CwdChanged` | async | Repo association | cwd |
| `PreCompact` | async | Context compaction marker | trigger |

Not subscribed (and why): `MessageDisplay` (would see assistant text on every batch — privacy and load), `InstructionsLoaded`, `FileChanged`, `ConfigChange`, `Elicitation*` (Notification covers the "needs you" signal), `Worktree*` (cwd covers it), `TaskCreated/Completed`, `PostToolBatch`, `Pre/PostModelSwitch`, `Setup`.

Hook handler facts relied upon (all VERIFIED): handlers can be command/http/mcp_tool/prompt/agent; default timeout 600 s for command; matching hooks run in parallel; `async: true` runs in background without blocking; command hooks run with no controlling terminal; exit 0 with no output = no decision; hook entries merge across user/project/local settings; `disableAllHooks` exists; HTTP hooks treat connection failure as a non-blocking error (shown as a hook-error notice in the transcript, which is why Vector uses a command shim instead).

### 2.3 Remote Control facts relied upon (VERIFIED)

- Pro plan supported; claude.ai login required; outbound HTTPS only, no inbound ports.
- One remote session per interactive process; `claude remote-control` server mode runs many (default capacity 32) with `--spawn same-dir|worktree|session`.
- Laptop sleep / network drop: reconnects automatically when the machine comes back. Server mode gives up after ~10 min of outage; interactive mode retries indefinitely.
- Permission prompts and `AskUserQuestion` stay open until answered.
- Push: "Push when Claude decides" and "Push when actions required" toggles; skipped while you're focused on the terminal; `CLAUDE_CLIENT_PRESENCE_FILE` suppresses while a marker file exists.
- RC stores the session transcript on Anthropic servers while connected. (Relevant to the privacy story: Vector adds no new off-machine copy; RC already is one.)

### 2.4 Things that are UNKNOWN and how the design absorbs them · CHANGED (native iOS)

| ID | Unknown | Experiment | Pre-decided fallback (architecture unchanged) |
|---|---|---|---|
| U1 | While a sync `PermissionRequest` hook is still running, is the native dialog (terminal + RC app) already shown, or deferred until the hook returns? | E1 | **RESOLVED (OBSERVED): shown concurrently** (≤ ~30 ms after the hook starts). `Notification(permission_prompt)` arrives ~6 s later and is not a release trigger. Release triggers: §7.2. `hold_seconds` default stays 60. |
| U2 | If the hook returns a decision after the user already answered natively, which wins? | E2 | **RESOLVED (OBSERVED): the native answer wins; late hook output is ignored** (including a late `setMode`). Native Allow does not kill the hook; native Deny kills it (SIGTERM). Late phone decisions are harmless but ineffective; they are `delivered` and never claimed as applied until outcome correlation (§7.4). |
| U3 | Is the shim's parent PID the `claude` process when hooks use exec form? | E3 | If not: walk up the process tree (`ps -o ppid=`) until an executable named `claude`/`node` with argv containing `claude`; if still ambiguous, liveness falls back to SessionEnd + 10 min inactivity. |
| U4 | Does a permission-approved tool reliably produce `PostToolUse`/`PostToolUseFailure` that we can correlate without `tool_use_id`? | E4 | Correlate by (session_id, tool_name, sha256 of canonical tool_input, ±120 s). If correlation fails, the request shows "decided" without "outcome". |
| U5 | How stale can the displayed mode get? | E5 | Display "as of" timestamp always; nothing else depends on mode freshness. |
| U6 | Subagent event completeness across CLI / VS Code / Desktop-hosted sessions | E6 | Subagent rows show "partial" badge when SubagentStart lacks a matching Stop within session lifetime. |
| U7 | Does `$CLAUDE_CODE_BRIDGE_SESSION_ID` equal the ID in the `claude.ai/code/<id>` URL, and does that URL open the Claude app as a universal link? | E7 | If the ID differs: deep link opens `https://claude.ai/code` (session list). If the universal link opens Safari instead of the Claude app: the app shows a "Copy link / Open Claude" pair and opens the Claude app by its URL scheme if one is discoverable at E7, else Safari. |
| U8 † | APNs alert delivery latency on iPhone 12 / iOS 27 within the hold window | E9 | **BLOCKED on the free team (OBSERVED); route `apns` only.** Free-team equivalent: in-app local notification latency from the stream while the app is open. Hold window stays tunable. |
| U9 † | App behaviour when backgrounded for long periods (SSE dropped, snapshot freshness) | E10 | Designed for it: SSE only while foreground; reconnect with `Last-Event-ID` on `scenePhase == .active`; snapshot refetch on gaps; widgets and Live Activity show their own freshness timestamps. |
| U10 | Exit status for Bash on `PostToolUse` vs `PostToolUseFailure` (does non-zero exit count as failure?) | E8 | Passive test detection records "ran"/"failed tool" only; authoritative test state comes from configured checks (§12). |
| U11 † | Real ActivityKit push budget (priority 10 throttling; `frequentPushesEnabled`) | E16 | **BLOCKED on the free team; route `apns` only.** Fallback defaults unchanged (priority 5 routine; coalescing 30 s, rising to 120 s on throttling). Local activity updates are not push-budgeted. |
| U12 † | Push-to-start reliability and wake-for-token behaviour on iOS 27 | E15 | **BLOCKED on the free team (OBSERVED: no push-to-start token is delivered).** Local start when the app is active is the free-team path (OBSERVED to work). Remote start stays designed for route `apns`. |
| U13 † | Whether a lock-screen notification action ("Deny") completes the challenge → sign → POST round trip reliably before the hold expires | E17 | Deny action falls back to opening the app at the request; the hold-and-release backstop still applies. |
| U14 † | Secure Enclave key behaviour across iOS updates, device restore, and Face ID re-enrolment | E11 | Biometry change invalidates only the approval key (by design, `.biometryCurrentSet`); `vector pair --rekey-approval` re-issues it. Device key loss (restore to new phone) = re-pair. |

---

## 3. Final product definition · CHANGED (native iOS)

**Vector is a single-user, self-hosted companion to Claude Code on one Mac. A Go daemon collects Claude Code hook events from every local session, Git state, and configured check results into SQLite. A native SwiftUI iPhone app, reachable to the daemon only over the owner's tailnet, shows all sessions, a global activity feed, Git and check health, audit history, and an inbox of pending permission requests that can be answered with a Face-ID-gated, server-verified signature when the owner is away from the Mac. APNs delivers alerts; an ActivityKit Live Activity and a Lock Screen widget show live status. Claude Code Remote Control remains the place to read and steer conversations; Vector links into it and never sends prompts, changes modes freely, or runs arbitrary commands.**

In scope (complete product, all built before "done"):

1. Session dashboard (all sessions, status, project, branch, mode-as-observed, last activity, duration, RC link).
2. Session detail (live status, current activity, subagents, Git, checks, recent events, pending permissions).
3. Permission inbox with Deny / Allow once / Allow for this session / Allow + switch to Accept Edits, each a signed, audited decision.
4. Global activity feed.
5. Projects: repos with Git state, PR/CI (opt-in), checks with history, trigger-by-ID.
6. Alerts (APNs on route `apns`, local notifications on route `foreground`): permission needed (with Deny / Review actions), turn completed (configurable), turn failed, session lost, check failed, daemon restarted after crash.
7. Live Activity: aggregate status of active sessions; local (app-updated) on the free team, remote on route `apns`; stale-date signalling when updates stop.
8. Lock Screen accessory widget and small Home Screen widget.
9. Connection health: tailnet reachable, daemon up, per-session process alive, last heartbeat, last Mac wake, APNs status.
10. Audit screen: decisions, auth events, device changes, with signature verification status.
11. Settings: device and key status, notification rules, quiet hours, Live Activity preferences, privacy toggles, approval policy (read-only), retention.
12. CLI on the Mac: install/uninstall hooks, APNs key import, pair device, re-key approval, revoke device, doctor, status, export/verify audit.

Out of scope permanently: sending prompts, reading/streaming conversation text, arbitrary command execution, terminal keystroke injection, screen capture, mode picker, bypass/auto control, cloud relay, multi-user, Windows/Linux daemon, App Store distribution. A web client is not part of this build (§1, Future extensibility).

---

## 4. Architecture · CHANGED (native iOS)

```text
 MacBook (always-on, caffeinate)                                    iPhone 12 (iOS 27)
 ┌──────────────────────────────────────────────────────────┐       ┌───────────────────────────────┐
 │ claude (session A) ─┐                                    │       │ Claude app (Remote Control)   │
 │ claude (session B) ─┼─ hooks (exec form) ─► vector hook ──┐  │       │   chat, mode, prompts         │
 │ claude rc server   ─┘   async except PermissionRequest│  │       └──────────────▲────────────────┘
 │                                                       │  │                      │ universal link
 │   ~/Library/Application Support/Vector/       │  │       ┌──────────────┴────────────────┐
 │     vector.sock (0600) ◄──────────────────────────────────┘  │       │ Vector (SwiftUI app) │
 │     spool/*.jsonl (when daemon down)                     │       │  SSE stream (foreground)      │
 │                                                          │       │  HTTPS POST (signed actions)  │
 │  vector daemon (Go, launchd LaunchAgent)                     │       │  Secure Enclave keys (2)      │
 │   ├ ingest      socket server, spool replay              │       │ ├ Widget ext: Live Activity,  │
 │   ├ normalize   adapters: claudehooks/2026-10            │       │ │  Lock Screen + Home widgets │
 │   ├ store       SQLite WAL, single writer                │       │ └ Notification Service ext:   │
 │   ├ sessions    state machine, PID liveness              │       │    decrypts alert payloads    │
 │   ├ arbiter     permission hold/release                  │       │  App Group: snapshot, keys    │
 │   ├ presence    HID idle via ioreg                       │       └──────────────▲────────────────┘
 │   ├ gitc        porcelain v2 collector                   │                      │
 │   ├ checks      named commands from config only          │   HTTPS over tailnet │ (Tailscale iOS app)
 │   ├ notify      rules, dedupe ─► apns (alerts)           │                      │
 │   ├ liveactivity aggregate state ─► apns (liveactivity)  │   tailscale serve :443 ─► 127.0.0.1:7317
 │   ├ api         REST + SSE on 127.0.0.1:7317             │
 │   └ auth        pairing, challenges, tokens, signatures  │   apns ─► api.push.apple.com (HTTP/2, outbound)
 └──────────────────────────────────────────────────────────┘        ─► APNs ─► iPhone
```

### 4.1 Locked stack

| Layer | Choice |
|---|---|
| Daemon + CLI + hook shim | One Go binary `vector` (Go 1.23+). Subcommands: `daemon`, `hook`, `install`, `uninstall`, `apns`, `pair`, `devices`, `doctor`, `status`, `audit`, `checks`, `lockdown`. |
| Persistence | SQLite 3 in WAL mode via `modernc.org/sqlite` (pure Go, no cgo). Migrations embedded, forward-only. |
| Hook → daemon IPC | Unix domain socket, newline-delimited JSON, file mode 0600 in a 0700 directory. |
| Real-time to phone | Server-Sent Events, `GET /api/v1/stream`, bearer-token auth, resume by `Last-Event-ID`. Foreground only. |
| Actions from phone | HTTPS POST JSON; decisions and admin actions carry an ECDSA P-256 signature over a statement; idempotency key required. |
| iPhone client | Native app: Swift 6, SwiftUI, Observation, URLSession, CryptoKit (Secure Enclave), LocalAuthentication, UserNotifications, ActivityKit, WidgetKit, App Intents, BackgroundTasks. No third-party Swift dependencies. Deployment target iOS 18.0 (needed for `input-push-token` push-to-start; device runs iOS 27). |
| App extensions | Widget extension (Live Activity + widgets); Notification Service Extension. Shared Swift package `VectorKit`. App Group + shared Keychain access group. |
| Network | Tailscale; `tailscale serve --bg --https=443 http://127.0.0.1:7317`. MagicDNS name `<mac>.<tailnet>.ts.net`. Tailscale iOS app on the phone. |
| Auth | QR pairing code → two Secure Enclave keys registered → challenge-signed short-lived bearer tokens; per-decision signatures (approval key gated by Face ID). |
| Notifications | APNs token-based auth (ES256 JWT from a `.p8` key kept in the macOS Keychain), HTTP/2 from the daemon, alert pushes encrypted end-to-end for the NSE, `liveactivity` pushes for the Live Activity. |
| Service management | launchd LaunchAgent in the user's GUI domain. |
| Go libraries | `modernc.org/sqlite`, `github.com/oklog/ulid/v2`, `github.com/BurntSushi/toml`; stdlib for everything else (`net/http` HTTP/2 client for APNs, `crypto/ecdsa` for JWT signing and statement verification, `crypto/aes`+`cipher` GCM for push payload encryption, `log/slog`). Licence check enforced in CI (§21). |

### 4.2 Why one binary, three roles

- `vector hook <Event>` is spawned by Claude Code per hook event. It must start fast, never block Claude unless it's PermissionRequest, never print anything except a decision, and never fail visibly. It reads stdin, wraps it, writes to the socket (or spool), exits 0.
- `vector daemon` is the long-lived process under launchd.
- Everything else is admin CLI. Sharing one binary guarantees the shim and daemon always speak the same protocol version after an upgrade.


---

## 5. Claude Code integration

### 5.1 Integration surfaces used — exactly these

| Surface | Used for | Not used for |
|---|---|---|
| Command hooks (exec form) in `~/.claude/settings.json` | All event ingestion; PermissionRequest decisions | — |
| `$CLAUDE_CODE_BRIDGE_SESSION_ID` env (read by shim) | RC deep link | — |
| Shim parent PID + process start time | Liveness | Any signal sending to Claude |
| `transcript_path` stat (mtime/size only) | Backfill on daemon start, "recently active" hint | Reading content — never |
| `claude --version` (run by `vector doctor`) | Compatibility warnings | — |
| Agent SDK / control protocol | — | Not applicable to interactive CLI sessions |
| PTY / AppleScript / screen capture | — | Forbidden |

### 5.2 Hook installation

`vector install` merges this block into `~/.claude/settings.json` (user scope = all projects), after writing `settings.json.vector-backup-<timestamp>`. Entries are identified by the absolute path of the `vector` binary; `vector uninstall` removes exactly those entries and nothing else. Project/local settings are never touched.

```json
{
  "hooks": {
    "SessionStart":       [{ "hooks": [{ "type": "command", "command": "/usr/local/bin/vector", "args": ["hook", "SessionStart"], "async": true }] }],
    "SessionEnd":         [{ "hooks": [{ "type": "command", "command": "/usr/local/bin/vector", "args": ["hook", "SessionEnd"], "timeout": 2 }] }],
    "UserPromptSubmit":   [{ "hooks": [{ "type": "command", "command": "/usr/local/bin/vector", "args": ["hook", "UserPromptSubmit"], "async": true }] }],
    "PreToolUse":         [{ "hooks": [{ "type": "command", "command": "/usr/local/bin/vector", "args": ["hook", "PreToolUse"], "async": true }] }],
    "PostToolUse":        [{ "hooks": [{ "type": "command", "command": "/usr/local/bin/vector", "args": ["hook", "PostToolUse"], "async": true }] }],
    "PostToolUseFailure": [{ "hooks": [{ "type": "command", "command": "/usr/local/bin/vector", "args": ["hook", "PostToolUseFailure"], "async": true }] }],
    "PermissionRequest":  [{ "hooks": [{ "type": "command", "command": "/usr/local/bin/vector", "args": ["hook", "PermissionRequest"], "timeout": 150 }] }],
    "PermissionDenied":   [{ "hooks": [{ "type": "command", "command": "/usr/local/bin/vector", "args": ["hook", "PermissionDenied"], "async": true }] }],
    "Notification":       [{ "hooks": [{ "type": "command", "command": "/usr/local/bin/vector", "args": ["hook", "Notification"], "async": true }] }],
    "Stop":               [{ "hooks": [{ "type": "command", "command": "/usr/local/bin/vector", "args": ["hook", "Stop"], "async": true }] }],
    "StopFailure":        [{ "hooks": [{ "type": "command", "command": "/usr/local/bin/vector", "args": ["hook", "StopFailure"], "async": true }] }],
    "SubagentStart":      [{ "hooks": [{ "type": "command", "command": "/usr/local/bin/vector", "args": ["hook", "SubagentStart"], "async": true }] }],
    "SubagentStop":       [{ "hooks": [{ "type": "command", "command": "/usr/local/bin/vector", "args": ["hook", "SubagentStop"], "async": true }] }],
    "CwdChanged":         [{ "hooks": [{ "type": "command", "command": "/usr/local/bin/vector", "args": ["hook", "CwdChanged"], "async": true }] }],
    "PreCompact":         [{ "hooks": [{ "type": "command", "command": "/usr/local/bin/vector", "args": ["hook", "PreCompact"], "async": true }] }]
  }
}
```

Rules:
- `SessionEnd` is synchronous with `timeout: 2` because the docs give SessionEnd hooks a shared 1.5 s budget and async background work may be cut when the process exits (INFERRED). The shim's socket write is sub-millisecond; spool fallback is a local file append.
- `PermissionRequest` timeout (150 s) must exceed the shim's own hard deadline (`hold_seconds_max` 120 s + 5 s). Claude Code must never kill the shim; the shim always exits on its own.
- `vector install` refuses to proceed if `disableAllHooks` is true at user level and tells you why.
- `vector doctor` re-reads the merged effective settings and verifies every entry is present.

### 5.3 The shim (`vector hook <Event>`)

```
1. Read stdin fully (cap 1 MiB; larger → truncate tool_input fields, set "truncated": true).
2. Build frame:
   { "v": 1, "type": "hook", "event": "<Event>",
     "shim_ts": "<RFC3339Nano>", "shim_mono": <ns since boot>,
     "ppid": <getppid()>, "ppid_start": <kinfo_proc start time, unix µs>,
     "bridge_session_id": $CLAUDE_CODE_BRIDGE_SESSION_ID or null,   // per-frame; the daemon latches it (§6.1)
     "claude_code_remote": $CLAUDE_CODE_REMOTE or null,
     "raw": <stdin JSON object> }
3. If Event != PermissionRequest:
     connect vector.sock (timeout 50 ms) → write frame → close → exit 0
     on any failure → append frame to spool/<yyyymmdd>.jsonl (O_APPEND, 0600) → exit 0
4. If Event == PermissionRequest:
     frame.type = "permission_request"
     connect vector.sock (timeout 50 ms); on failure → exit 0 with no output (native prompt)
     write frame; read one response line with deadline = server-provided hold + 5 s, hard cap 125 s
     response {"v":1,"type":"permission_response","output": <object|null>}
     if output != null → print JSON.stringify(output) to stdout → exit 0
     else → exit 0 with no output
5. Never write to stderr except under VECTOR_DEBUG=1. Never exit non-zero.
```

The shim does not redact. Redaction happens in the daemon, before anything is persisted, so the policy lives in one place. The raw frame crosses only a 0600 Unix socket on the same machine.

### 5.4 Adapter layer (schema-change resilience)

`internal/claude/adapter` contains one adapter per known hook-schema generation. The current one is `claudehooks/2026-10`. An adapter is a pure function `Raw → (NormalizedEvent[], Warnings)`.

- Required-field check per event (e.g. PreToolUse requires `session_id`, `tool_name`). Missing → emit `hook.parse_error` (severity warning) and keep the raw frame in `raw_hook_events`.
- Unknown top-level keys are recorded as `unknown_fields` on the normalized event (names only, never values) so drift shows up in Health.
- Unknown event names → `claude.unknown_event` with the name.
- Internal `SubagentStop` (empty `agent_type`, no open `SubagentStart` for that `agent_id`) is dropped before normalisation and only counted; the adapter never touches its `last_assistant_message`. (OBSERVED: fires once after every turn.) · CHANGED (rev 3)
- A new Claude Code schema generation = a new adapter file + fixtures; the normalized schema stays.

---

## 6. Session architecture

### 6.1 Identity

- **Session** = one Claude Code conversation, keyed by Claude's `session_id`. Vector assigns its own ULID `id`; `claude_session_id` is unique.
- **Process** = the `claude` OS process hosting it, identified by `(pid, pid_start_us)` from the shim. One process can host several sessions over time (`/clear`, `/resume`, `fork`). One RC server process hosts many sessions concurrently.
- **Lineage**: `SessionStart.source ∈ {clear, resume, fork}` links to the predecessor session in the same process: `predecessor_session_id` is the last session seen on that `(pid, pid_start_us)`. **`source = compact` keeps the same `session_id` (OBSERVED: `PreCompact` then `SessionStart(compact)`, no `SessionEnd`); it creates no new session and no predecessor link and only emits `context.compacted` on the existing session.** `clear` emits `SessionEnd(clear)` then `SessionStart(clear)` with a new `session_id`. · CHANGED (rev 3)
- **Remote Control bridge id**: `CLAUDE_CODE_BRIDGE_SESSION_ID` is absent on `SessionStart` (before RC connects) and on `SessionEnd` (OBSERVED). The daemon **latches** `bridge_session_id` onto the process binding from the first frame that carries a non-empty value, keeps it across later frames that omit it, and **clears it when the process ends** (liveness loss or process change), never because a frame omits it. Sessions in the same process inherit the latched id. · CHANGED (rev 3)

Duplicate handling: the same `claude_session_id` seen from a different `(pid, start)` = resumed in another terminal. Vector updates the process binding and records `session.process_changed`. Two live processes reporting the same session ID at once → both bindings kept, session flagged `contended` (RC docs describe this case refusing to start RC in the second terminal).

### 6.2 State machine

```text
            SessionStart                 UserPromptSubmit / PreToolUse
 (new) ───────────────► idle ─────────────────────────────────────► working
                         ▲  ▲                                          │
             Stop        │  │ decision returned / PostToolUse          │ PermissionRequest
     ┌───────────────────┘  └────────────── awaiting_permission ◄──────┤
     │                                                                 │ Notification(idle_prompt|
  working                                                              │  agent_needs_input|elicitation_dialog)
     │ StopFailure                                                     ▼
     └──────────► errored ──(next prompt)──► working              needs_input ──(prompt)──► working

 any ── SessionEnd ──► ended(reason)
 any ── process dead (liveness) ──► lost          lost ── any hook event ──► (previous live state)
 any ── no events 6h AND process unknown ──► stale (display only)
 awaiting_permission ── delivered deny+interrupt, or native deny (shim killed, socket closes) ──► idle
        (no Stop is emitted after an interrupt or a native deny, OBSERVED, so the decision/abandon event itself ends the turn)
```

`status` is derived from events only; there is no client-settable status.

### 6.3 Liveness · CHANGED (native iOS: wording only — "Web Push" → "APNs alert")

- Every 10 s the daemon checks each session whose state ∉ {ended} and has a known process: `kill(pid, 0)` plus start-time comparison via `sysctl kern.proc.pid` (guards PID reuse). Dead → `session.process_lost`, state `lost`, APNs alert "Session lost" if it was `working` or `awaiting_permission`.
- Sessions without a known process (U3 fallback): `lost` after 10 min with no events while state was `working`; untouched if `idle`.
- Mac sleep: the daemon's 5 s ticker detects a wall-clock gap > 30 s versus monotonic time → emits `daemon.wake_detected {slept_seconds}` and runs a liveness sweep immediately.

### 6.4 Daemon restart recovery · CHANGED (native iOS: wording only — "Web Push" → "APNs alert")

On start:
1. Open DB; if the previous `daemon_runs` row has no `clean_shutdown_at` → record crash, APNs alert "Vector restarted after a crash" (once per hour max).
2. Replay `spool/*.jsonl` in file order through the normal ingest path, then delete each file after its last frame commits. Frames carry `shim_ts`; ordering within a session is by `(shim_mono, arrival)`.
3. Liveness sweep over all non-ended sessions.
4. Backfill hint: for each `~/.claude/projects/*/*.jsonl` modified in the last 24 h whose stem is not a known `claude_session_id`, create a session in state `stale` with `discovered_via = 'transcript_stat'`, cwd decoded from the directory name only if unambiguous, else null. No content is read.
5. Resume pending permission requests? No: any request that was `pending` at crash time is set to `released` with reason `daemon_restart` (its shim saw the socket close and already exited with no decision → native prompt).

### 6.5 Concurrency

Ingest is a single goroutine draining a buffered channel (cap 4096) into one SQLite write transaction per batch (≤ 50 frames or 20 ms). Collectors and the API read through a separate read-only connection pool. The arbiter keeps in-memory state for pending requests and persists every transition through the writer.

---

## 7. Permission architecture · CHANGED (native iOS: §7.1, §7.2 hold condition, §7.3, §7.5, §7.6)

### 7.1 Principles

1. **The native permission path is the authority.** Vector can answer first; it can never stop the native prompt from eventually appearing.
2. **Fail toward the native prompt, never toward Allow.** Every failure (daemon down, phone offline, timeout, malformed decision, bad signature, race) results in "no decision", which means the normal dialog in the terminal and RC app.
3. **Deny is cheap, Allow is gated — and both are proven, not asserted.** Every decision carries an ECDSA signature from a Secure Enclave key on the paired phone over a statement naming the request, the decision and the hash of the exact tool input shown. Deny may be signed with the device key (no Face ID). Every Allow must be signed with the approval key, which the Secure Enclave will only use after a successful Face ID match against the currently enrolled face. The server verifies the signature; it never trusts a client-reported "Face ID succeeded".
4. **No rule persistence from the phone.** Only `destination: "session"` (memory-only, cleared when the session ends) is ever sent. Never `localSettings`, `projectSettings`, `userSettings`.
5. **No bulk approve.** Each request is decided individually.

### 7.2 Hold-and-release flow

```text
Claude Code ── PermissionRequest ──► vector hook ──(socket)──► daemon.arbiter
                                                            │
                         ┌──────────────────────────────────┤ compute hold_seconds:
                         │ 0  if presence.active (HID idle < presence_idle_s, default 90 s)
                         │ 0  if no device with 'approve' scope has: an unrevoked approval key and an
                         │    alert route other than 'none' (§0.1): 'apns' (valid registration, notifications
                         │    authorised, APNs healthy) or 'foreground' (open stream, heartbeat < 20 s)
                         │ 0  if session.policy = 'native_only'
                         │ 0  if tool matches never_remote list (config)
                         │ else hold_seconds (default 60, max 120)  [E1]
                         └──────────────────────────────────┤
 hold = 0 ─► respond output=null immediately ─► native prompt (record 'released: presence|policy')
 hold > 0 ─► persist request(pending, expires_at) ─► SSE event ─► alert on the route (APNs alert, or local notification)
                                                                  + Live Activity update (remote on route 'apns'; local when the app is active)
             wait for first of:
               a) valid decision via POST /permissions/{id}/decision  ─► respond output ─► 'delivered'
               b) expires_at reached                                   ─► respond null   ─► 'released: timeout'
               c) PostToolUse / PostToolUseFailure, same session,
                  same tool_name + input_hash (native Allow)          ─► respond null   ─► 'released: native_answered'
               d) presence becomes active during hold                  ─► respond null   ─► 'released: presence'
               e) shim socket closes (native Deny kills the hook; crash) ─►              ─► 'abandoned' (reason native_deny when no Stop/exit follows)
               f) SessionEnd / process lost for that session           ─►                ─► 'abandoned'
```

**Head start, not first refusal (OBSERVED, §2.4 U1/U2).** The native dialog appears concurrently with the held hook; Vector cannot defer it. A native Allow does *not* kill the shim, so the only signals that the native path answered are the socket closing (native Deny) and a matching `PostToolUse`/`PostToolUseFailure` (native Allow). `Notification(permission_prompt)` arrives ~6 s late, so it is recorded as `attention.needed` and is **not** a release trigger. While the request is still `pending` the phone may show it although the owner already answered natively; a decision signed in that window is accepted, audited, and ignored by Claude Code. The UI therefore says "Delivered to Claude Code", never "Allowed", until the outcome is correlated (§7.4). · CHANGED (rev 3)

Desk-presence routing is the key UX choice: when you're at the Mac, Vector gets out of the way instantly (no hold), so the terminal prompt appears with no added latency. Presence = `HIDIdleTime` from `ioreg -c IOHIDSystem` polled every 5 s, plus the optional marker file `~/.vector-present` that you can toggle from a Shortcut/screen-lock listener (same pattern as Claude Code's `CLAUDE_CLIENT_PRESENCE_FILE`).

### 7.3 Decision → hook output mapping

| Phone action | Hook stdout | Signing key required |
|---|---|---|
| Deny | `{"hookSpecificOutput":{"hookEventName":"PermissionRequest","decision":{"behavior":"deny","message":"Denied from Vector"}}}` | device key (or approval key) |
| Deny and stop Claude | same with `"interrupt": true` | device key (or approval key) |
| Allow once | `{"hookSpecificOutput":{"hookEventName":"PermissionRequest","decision":{"behavior":"allow"}}}` | approval key (Face ID each time) |
| Allow for this session | allow + `"updatedPermissions": [<the request's own permission_suggestions entry with type addRules>, destination forced to "session"]` | approval key (Face ID each time) |
| Allow + switch to Accept Edits | allow + `"updatedPermissions":[{"type":"setMode","mode":"acceptEdits","destination":"session"}]` | approval key (Face ID each time) |

Revision 1 had a 10-minute step-up window for Allow once. It is removed: with a native Secure Enclave key, each Allow costs one Face ID glance (about a second), and a per-decision signature is strictly stronger than a time window. There is no "unlocked for 10 minutes" state anywhere.

#### 7.3.1 Signed decision protocol

1. When the app opens a pending request it calls `GET /permissions/{id}`, which returns the request plus a single-use `challenge` (32 random bytes, base64url) that expires at `min(request.expires_at, now + 90 s)`.
2. The app builds the statement as UTF-8 JSON (the exact bytes are what gets signed; the server parses the signed bytes, so no canonicalisation step exists):
   ```json
   {"v":1,"typ":"vector.decision","device_id":"01JB…","key":"approval",
    "request_id":"01JA…","kind":"allow_once","input_hash":"sha256:9f2c…",
    "note_sha256":null,"challenge":"q8Zr…","issued_at":1759650000}
   ```
3. For an Allow kind, the app signs with the approval key: `SecureEnclave.P256.Signing.PrivateKey(dataRepresentation:authenticationContext:)` loaded with an `LAContext` whose `localizedReason` names the project and command; the Secure Enclave refuses to sign unless Face ID matches the currently enrolled face (`.biometryCurrentSet` access control). For Deny, it signs with the device key (no prompt).
4. `POST /permissions/{id}/decision` with `{"statement": base64url(bytes), "signature": base64(DER), "note": …}` plus `Authorization: Bearer` and `Idempotency-Key`.
5. The server checks, in order, and rejects with the given code on failure: bearer token valid and belongs to `device_id` (401); device has `approve` scope (403); `key` is allowed for `kind` (422 `wrong_key`); signature verifies against that device's stored public key for that purpose (422 `bad_signature`); `typ`, `v`, `request_id`, `kind` match the URL and body (422); `challenge` exists, belongs to this device and request, unused, unexpired (410 `challenge_expired`); `issued_at` within ±120 s of server time (422 `clock`); `input_hash` equals the stored request's hash (422 `input_changed`); `note_sha256` matches the note (422). Only then does the arbiter's compare-and-set run (409 if already resolved).
6. The challenge is marked used in the same transaction as the decision. The statement bytes and signature are stored in `permission_decisions` and can be re-verified offline with `vector audit verify`.

The app does not recompute `input_hash` (it never receives the raw tool input, only the minimised display form); it echoes the hash that came with the request it displayed. Binding it into the signature means a Face ID approval is tied to the exact request version shown on screen: if the stored request differs from what the app fetched, the signature fails to match and nothing is allowed.

"Allow for this session" is only offered when `permission_suggestions` contains an `addRules` entry; Vector rewrites only `destination` and never invents rule content. "Allow + switch to Accept Edits" is only offered when the observed mode is `default` and the request is an edit-type tool. "Allow + switch" to `auto`, `dontAsk`, `bypassPermissions` or `plan` does not exist in the API — the server rejects any mode other than `acceptEdits` with 422.

Deny `message` text is fixed server-side (optionally with a phone-entered note ≤ 200 chars that is shown to Claude). It is user-authored text going into Claude's context, which is the only way Vector ever influences the model; the UI labels it "Note to Claude".

### 7.4 Race and idempotency rules

- Request state transitions are compare-and-set in one SQL statement: `UPDATE permission_requests SET state='delivered' … WHERE id=? AND state='pending'`. Rows affected = 0 → HTTP 409 with the current state; the phone shows what actually happened.
- The arbiter writes the hook response only after the transition commits.
- Every decision POST carries `Idempotency-Key`; a replay returns the original result.
- Concurrent requests: allowed and expected (several sessions; parallel tool calls in one session). Each has its own row, own hold timer. The inbox sorts by `expires_at` ascending.
- Correlation to outcome (U4): on `PostToolUse`/`PostToolUseFailure` in the same session with the same `tool_name` and `input_hash` within 120 s after a delivered request, set `outcome = succeeded|failed`. Until then the request is `delivered` with `outcome NULL`; the terminology everywhere (API, UI, audit, events) is **delivered**, not allowed/denied, until correlated. If the matching `PostToolUse` arrives while the request is still `pending`, it becomes `released: native_answered` (the owner answered natively first) and a later phone decision returns 409. Interrupt and native-deny paths produce no `PostToolUse`; they end in `abandoned`/`idle` (§6.2). `PermissionDenied` after allow is an impossible path, logged as an anomaly. · CHANGED (rev 3)

### 7.5 What the phone shows

In the app (`PermissionDetailView`, §16):

```text
PERMISSION NEEDED                         0:47 left
MIL · main · session "fix auth flow"
Mode: Manual (as of 14:02:11)

Bash
  npm install zod
  cwd: ~/dev/mil

Flags: network · package install

[ Deny ]                         [ Allow once  (Face ID) ]
More ▸  Allow for this session (Bash(npm install:*))
        Allow + switch to Accept Edits
        Deny and stop Claude · Add note to Claude
        Open in Claude app ↗
```

As a notification (category `PERMISSION`, §13.2): title "Permission needed · MIL", body "Bash: npm install zod", actions **Deny** (`.authenticationRequired` + `.destructive`: device must be unlocked; runs in the background, signs with the device key) and **Review** (`.foreground`: opens `PermissionDetailView`, where Allow requires Face ID). There is deliberately no Allow action on the notification or the Live Activity: Allow always happens in the app with the full request visible.

Risk flags are computed locally by simple rules (network commands, package installs, `rm`, `sudo`, `git push`, paths outside cwd, writes to protected paths list from the docs). They are labels, not decisions.

### 7.6 Audit

Every request and every decision attempt (including rejected ones: 401, 403, 409, 410, 422) writes `audit_log` with device id, scope, IP as seen by tailscale serve (`X-Forwarded-For`), `Tailscale-User-Login` header, signing key id and purpose, the signed statement and signature (for accepted and rejected attempts alike), the verification result, request id, decision, and the exact hook output JSON. `vector audit export --since 30d` writes JSONL; `vector audit verify` re-checks every stored signature against the device public keys. The app's Audit screen (§16) shows the same records. Audit rows are never deleted by retention.


---

## 8. Data model (SQLite DDL, migration 0001) · CHANGED (native iOS)

Changed in revision 2: `permission_decisions` (signature columns), the whole devices/auth/push block (`device_keys`, `auth_challenges`, `access_tokens`, `apns_registrations`, `live_activities` replace `device_credentials`, `web_sessions`, `webauthn_credentials`, `push_subscriptions`), `notifications` (APNs fields). All other tables are unchanged.

Conventions: IDs are ULIDs (TEXT, sortable). Times are INTEGER unix milliseconds UTC. JSON columns are TEXT with `CHECK (json_valid(col))`. `PRAGMA foreign_keys=ON; journal_mode=WAL; synchronous=NORMAL; busy_timeout=5000`.

```sql
CREATE TABLE schema_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);

CREATE TABLE daemon_runs (
  id TEXT PRIMARY KEY, version TEXT NOT NULL, started_at INTEGER NOT NULL,
  clean_shutdown_at INTEGER, crash_detected_at INTEGER, claude_code_version TEXT
);

-- Projects & repositories ---------------------------------------------------
CREATE TABLE repositories (
  id TEXT PRIMARY KEY,
  root_path TEXT NOT NULL UNIQUE,            -- git rev-parse --show-toplevel
  git_common_dir TEXT,                        -- groups worktrees of one repo
  remote_url_redacted TEXT,                   -- credentials stripped
  default_branch TEXT,
  first_seen_at INTEGER NOT NULL, last_seen_at INTEGER NOT NULL
);
CREATE TABLE projects (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,                         -- config override or basename(root)
  repository_id TEXT REFERENCES repositories(id),
  path TEXT NOT NULL UNIQUE,                  -- non-git dirs are projects too
  pinned INTEGER NOT NULL DEFAULT 0,
  pr_tracking INTEGER NOT NULL DEFAULT 0,     -- opt-in gh usage
  approval_policy TEXT NOT NULL DEFAULT 'remote_allowed'
     CHECK (approval_policy IN ('remote_allowed','native_only')),
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL
);

-- Sessions -----------------------------------------------------------------
CREATE TABLE sessions (
  id TEXT PRIMARY KEY,
  claude_session_id TEXT NOT NULL UNIQUE,
  project_id TEXT REFERENCES projects(id),
  cwd TEXT, transcript_path TEXT,
  title TEXT,                                  -- session_title if provided
  model TEXT,
  status TEXT NOT NULL CHECK (status IN
     ('idle','working','awaiting_permission','needs_input','errored','ended','lost','stale')),
  status_reason TEXT,
  permission_mode TEXT CHECK (permission_mode IN
     ('default','acceptEdits','plan','auto','dontAsk','bypassPermissions')),
  permission_mode_observed_at INTEGER,
  pid INTEGER, pid_start_us INTEGER,
  contended INTEGER NOT NULL DEFAULT 0,
  bridge_session_id TEXT,                      -- Remote Control id
  start_source TEXT,                           -- startup|resume|clear|compact|fork|transcript_stat
  predecessor_session_id TEXT REFERENCES sessions(id),
  end_reason TEXT,
  current_activity TEXT,                       -- short label, e.g. "Bash: npm test"
  started_at INTEGER NOT NULL, last_event_at INTEGER NOT NULL,
  ended_at INTEGER,
  discovered_via TEXT NOT NULL DEFAULT 'hook'
);
CREATE INDEX sessions_status ON sessions(status, last_event_at DESC);
CREATE INDEX sessions_pid ON sessions(pid, pid_start_us);

CREATE TABLE subagents (
  id TEXT PRIMARY KEY,
  session_id TEXT NOT NULL REFERENCES sessions(id),
  agent_id TEXT NOT NULL, agent_type TEXT,
  started_at INTEGER NOT NULL, ended_at INTEGER,
  status TEXT NOT NULL CHECK (status IN ('running','completed','partial')),
  UNIQUE (session_id, agent_id)
);

CREATE TABLE permission_mode_observations (
  id TEXT PRIMARY KEY,
  session_id TEXT NOT NULL REFERENCES sessions(id),
  mode TEXT NOT NULL, observed_at INTEGER NOT NULL,
  via_event TEXT NOT NULL,                     -- hook event that carried it
  changed INTEGER NOT NULL                     -- 1 if differs from previous
);

-- Events -------------------------------------------------------------------
CREATE TABLE events (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,       -- SSE cursor; monotonic
  id TEXT NOT NULL UNIQUE,
  schema TEXT NOT NULL,                        -- 'vector.event/1'
  type TEXT NOT NULL,
  severity TEXT NOT NULL CHECK (severity IN ('debug','info','notice','warning','critical')),
  occurred_at INTEGER NOT NULL, received_at INTEGER NOT NULL,
  session_id TEXT REFERENCES sessions(id),
  project_id TEXT REFERENCES projects(id),
  source_kind TEXT NOT NULL CHECK (source_kind IN ('claude_hook','collector','daemon','user')),
  source_name TEXT NOT NULL,                   -- hook event name / collector name
  agent_id TEXT, tool_use_id TEXT,
  data TEXT NOT NULL CHECK (json_valid(data)),
  adapter TEXT, unknown_fields TEXT
);
CREATE INDEX events_session ON events(session_id, seq DESC);
CREATE INDEX events_type ON events(type, seq DESC);

CREATE TABLE raw_hook_events (                 -- 72 h retention, debugging only
  id TEXT PRIMARY KEY, received_at INTEGER NOT NULL,
  hook_event TEXT NOT NULL, frame TEXT NOT NULL,  -- REDACTED raw frame (see §9.3)
  parse_status TEXT NOT NULL
);

-- Permissions --------------------------------------------------------------
CREATE TABLE permission_requests (
  id TEXT PRIMARY KEY,
  session_id TEXT NOT NULL REFERENCES sessions(id),
  agent_id TEXT,
  tool_name TEXT NOT NULL,
  input_summary TEXT NOT NULL CHECK (json_valid(input_summary)),  -- redacted display form
  input_hash TEXT NOT NULL,                    -- sha256 canonical raw tool_input, for correlation
  mode_at_request TEXT,
  suggestions TEXT CHECK (suggestions IS NULL OR json_valid(suggestions)),
  risk_flags TEXT NOT NULL DEFAULT '[]',
  state TEXT NOT NULL CHECK (state IN ('pending','delivered','released','abandoned')),
  release_reason TEXT CHECK (release_reason IN
     ('presence','policy','no_device','timeout','native_answered','native_deny','daemon_restart','never_remote',
      'shim_disconnected','session_gone','degraded')),          -- NULL while pending/delivered
  hold_seconds INTEGER NOT NULL,
  requested_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, resolved_at INTEGER,
  outcome TEXT CHECK (outcome IN ('succeeded','failed','unknown'))   -- NULL until correlated
);
CREATE INDEX perm_pending ON permission_requests(state, expires_at);

CREATE TABLE permission_decisions (
  id TEXT PRIMARY KEY,
  request_id TEXT NOT NULL UNIQUE REFERENCES permission_requests(id),
  kind TEXT NOT NULL CHECK (kind IN
     ('deny','deny_interrupt','allow_once','allow_session_rule','allow_accept_edits')),
  note TEXT,
  device_id TEXT NOT NULL REFERENCES devices(id),
  signing_key_id TEXT NOT NULL REFERENCES device_keys(id),
  statement BLOB NOT NULL,                     -- exact signed bytes (§7.3.1)
  signature BLOB NOT NULL,                     -- DER ECDSA P-256 / SHA-256
  challenge_id TEXT NOT NULL UNIQUE REFERENCES auth_challenges(id),
  hook_output TEXT NOT NULL CHECK (json_valid(hook_output)),
  decided_at INTEGER NOT NULL,
  idempotency_key TEXT NOT NULL UNIQUE
);

-- Git / checks -------------------------------------------------------------
CREATE TABLE git_states (                      -- latest per repo
  repository_id TEXT PRIMARY KEY REFERENCES repositories(id),
  branch TEXT, head_oid TEXT, upstream TEXT,
  ahead INTEGER, behind INTEGER,
  staged INTEGER NOT NULL, unstaged INTEGER NOT NULL, untracked INTEGER NOT NULL,
  conflicted INTEGER NOT NULL,
  changed_files TEXT NOT NULL CHECK (json_valid(changed_files)),  -- [{path,xy}] cap 200
  recent_commits TEXT NOT NULL CHECK (json_valid(recent_commits)), -- [{oid,subject,at}] cap 10
  operation TEXT,                              -- merge|rebase|cherry-pick|bisect|null
  pr TEXT CHECK (pr IS NULL OR json_valid(pr)), -- {number,state,review,checks} via gh
  collected_at INTEGER NOT NULL, error TEXT
);
CREATE TABLE check_definitions (               -- mirrored from config on load
  id TEXT PRIMARY KEY,                         -- '<project>/<name>'
  project_id TEXT NOT NULL REFERENCES projects(id),
  name TEXT NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('test','build','lint','typecheck','other')),
  argv TEXT NOT NULL CHECK (json_valid(argv)), -- exec, never shell
  timeout_s INTEGER NOT NULL, remote_trigger INTEGER NOT NULL DEFAULT 1,
  config_hash TEXT NOT NULL
);
CREATE TABLE check_runs (
  id TEXT PRIMARY KEY,
  check_id TEXT REFERENCES check_definitions(id),   -- NULL for passive observations
  project_id TEXT NOT NULL REFERENCES projects(id),
  session_id TEXT REFERENCES sessions(id),
  trigger TEXT NOT NULL CHECK (trigger IN ('phone','cli','schedule','observed_claude')),
  state TEXT NOT NULL CHECK (state IN ('queued','running','passed','failed','timed_out','cancelled','observed')),
  exit_code INTEGER, started_at INTEGER, finished_at INTEGER,
  output_tail TEXT,                            -- last 8 KiB, redacted
  head_oid TEXT, dirty INTEGER
);

-- Devices, auth, notifications, audit ------------------------------------
CREATE TABLE devices (
  id TEXT PRIMARY KEY, name TEXT NOT NULL,
  platform TEXT NOT NULL CHECK (platform IN ('ios')),   -- 'web' reserved for a future client
  app_version TEXT, os_version TEXT, model TEXT,
  scopes TEXT NOT NULL CHECK (json_valid(scopes)),  -- ["observe","approve","checks","admin"]
  push_key_ref TEXT NOT NULL,                  -- macOS Keychain item holding this device's 32-byte AES push key
  paired_at INTEGER NOT NULL, last_seen_at INTEGER,
  revoked_at INTEGER, revoked_reason TEXT
);
CREATE TABLE device_keys (                     -- Secure Enclave public keys registered by the phone
  id TEXT PRIMARY KEY,
  device_id TEXT NOT NULL REFERENCES devices(id),
  purpose TEXT NOT NULL CHECK (purpose IN ('device','approval')),
  algorithm TEXT NOT NULL CHECK (algorithm IN ('ecdsa-p256-sha256')),
  public_key BLOB NOT NULL,                    -- X9.63 uncompressed point (65 bytes)
  access_control TEXT NOT NULL,                -- as reported at registration, e.g. 'privateKeyUsage' | 'privateKeyUsage+biometryCurrentSet'
  created_at INTEGER NOT NULL, last_used_at INTEGER,
  revoked_at INTEGER, revoked_reason TEXT       -- 'rekey'|'device_revoked'|'biometry_changed'
);
CREATE UNIQUE INDEX device_keys_active ON device_keys(device_id, purpose) WHERE revoked_at IS NULL;

CREATE TABLE auth_challenges (                 -- single-use nonces for sessions, decisions, admin actions
  id TEXT PRIMARY KEY,
  nonce_hash BLOB NOT NULL UNIQUE,             -- SHA-256 of the 32 random bytes sent to the phone
  device_id TEXT REFERENCES devices(id),       -- NULL only for pairing
  purpose TEXT NOT NULL CHECK (purpose IN ('session','decision','admin','pair','rekey')),
  target_id TEXT,                              -- permission_request id / admin action id
  created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, used_at INTEGER
);
CREATE TABLE access_tokens (                   -- short-lived bearer tokens minted from a device-key signature
  id TEXT PRIMARY KEY, device_id TEXT NOT NULL REFERENCES devices(id),
  token_hash BLOB NOT NULL UNIQUE,             -- SHA-256 of 32-byte random token
  created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,   -- 15 min
  revoked_at INTEGER
);
CREATE TABLE pairing_codes (
  code_hash BLOB PRIMARY KEY,
  purpose TEXT NOT NULL CHECK (purpose IN ('pair','rekey_approval')),
  device_id TEXT REFERENCES devices(id),       -- set for rekey_approval
  scopes TEXT NOT NULL,
  created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, used_at INTEGER
);
CREATE TABLE apns_registrations (
  id TEXT PRIMARY KEY,
  device_id TEXT NOT NULL REFERENCES devices(id),
  kind TEXT NOT NULL CHECK (kind IN ('alert','la_push_to_start','la_update')),
  token TEXT NOT NULL,                         -- hex
  environment TEXT NOT NULL CHECK (environment IN ('sandbox','production')),
  topic TEXT NOT NULL,                         -- bundle id, or '<bundle id>.push-type.liveactivity'
  live_activity_id TEXT REFERENCES live_activities(id),   -- for la_update
  created_at INTEGER NOT NULL, last_success_at INTEGER,
  last_error TEXT, failure_count INTEGER NOT NULL DEFAULT 0,
  invalidated_at INTEGER, invalidated_reason TEXT   -- 'Unregistered'|'BadDeviceToken'|'superseded'|'device_revoked'
);
CREATE UNIQUE INDEX apns_active ON apns_registrations(device_id, kind, token) WHERE invalidated_at IS NULL;

CREATE TABLE live_activities (
  id TEXT PRIMARY KEY,                         -- Vector id; also placed in attributes so the app can match it
  device_id TEXT NOT NULL REFERENCES devices(id),
  activity_id TEXT,                            -- ActivityKit Activity.id reported by the app
  started_via TEXT NOT NULL CHECK (started_via IN ('push_to_start','app')),
  state TEXT NOT NULL CHECK (state IN ('starting','active','ending','ended')),
  content_hash TEXT,                           -- of last sent content-state, to skip no-op updates
  last_update_at INTEGER, last_priority INTEGER,
  started_at INTEGER NOT NULL, rotate_at INTEGER NOT NULL,   -- started_at + 7h45m (8 h system limit)
  ended_at INTEGER,
  end_reason TEXT CHECK (end_reason IN ('idle','presence','rotate','user_dismissed','disabled','device_revoked','error'))
);
CREATE TABLE notifications (
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL,                          -- permission_needed|permission_resolved|turn_completed|turn_failed|session_lost|check_failed|daemon_crash
  dedupe_key TEXT NOT NULL,
  session_id TEXT, project_id TEXT, permission_request_id TEXT,
  title TEXT NOT NULL, body TEXT NOT NULL,     -- plaintext as rendered after NSE decryption (stored locally only)
  collapse_id TEXT,                            -- apns-collapse-id (≤ 64 bytes)
  interruption_level TEXT NOT NULL DEFAULT 'active' CHECK (interruption_level IN ('passive','active','time-sensitive')),
  created_at INTEGER NOT NULL,
  delivered_count INTEGER NOT NULL DEFAULT 0, failed_count INTEGER NOT NULL DEFAULT 0,
  last_apns_id TEXT, last_apns_status INTEGER, last_apns_reason TEXT,
  suppressed_reason TEXT                       -- quiet_hours|presence|rate_limit|disabled
);
CREATE UNIQUE INDEX notif_dedupe ON notifications(dedupe_key);
CREATE TABLE audit_log (                       -- never pruned
  id TEXT PRIMARY KEY, at INTEGER NOT NULL,
  actor_kind TEXT NOT NULL CHECK (actor_kind IN ('device','cli','daemon')),
  device_id TEXT, action TEXT NOT NULL, target TEXT,
  result TEXT NOT NULL,                        -- ok|denied|conflict|invalid|bad_signature|challenge_expired|error
  detail TEXT NOT NULL CHECK (json_valid(detail)),
  remote_addr TEXT, ts_user_login TEXT
);
CREATE INDEX audit_at ON audit_log(at DESC);
```

Mapping to the concepts the brief asked for: Session → `sessions` (+`subagents`); Project → `projects`; Repository → `repositories`; Event → `events`; PermissionRequest → `permission_requests`; PermissionDecision → `permission_decisions`; PermissionMode → `sessions.permission_mode` + `permission_mode_observations`; GitState → `git_states`; TestState/BuildState → `check_definitions` + `check_runs` (`kind` distinguishes); Connection → runtime health (§14) + `daemon_runs` + `devices.last_seen_at`; Notification → `notifications` + `apns_registrations` + `live_activities`; AuditEvent → `audit_log`; paired phone identity → `devices` + `device_keys` (+ `auth_challenges`, `access_tokens`).

Retention (configurable, defaults): `events` 30 days; `raw_hook_events` 72 h; `check_runs` 90 days or last 200 per check; `notifications` 30 days; `auth_challenges` 24 h after expiry (except those referenced by `permission_decisions`, kept forever); `access_tokens` 24 h after expiry; invalidated `apns_registrations` 30 days; ended `live_activities` 30 days; ended `sessions` 180 days (cascade their events first); `audit_log`, `permission_*` and `device_keys` (including revoked keys, needed to re-verify old signatures) forever. Pruning runs hourly in small batches.

---

## 9. Event model

### 9.1 Envelope

```json
{
  "schema": "vector.event/1",
  "seq": 18234,
  "id": "01JA9Z6Q0Y6S8M3K2B1V7T4XQH",
  "type": "tool.started",
  "severity": "info",
  "occurred_at": "2026-10-05T08:41:02.113Z",
  "received_at": "2026-10-05T08:41:02.119Z",
  "session_id": "01JA9Y…",
  "project_id": "01JA7…",
  "source": { "kind": "claude_hook", "name": "PreToolUse", "adapter": "claudehooks/2026-10",
              "claude_session_id": "abc123", "agent_id": null, "tool_use_id": "toolu_01…" },
  "data": { "tool": "Bash", "summary": "npm test", "detail": { "command": "npm test" } },
  "unknown_fields": []
}
```

Compatibility rules: consumers ignore unknown `type`s and unknown keys in `data`; a breaking change to any `data` shape creates a new type name (`tool.started.v2`), never a mutation; `schema` bumps only if the envelope changes.

### 9.2 Normalized types · CHANGED (native iOS: device and Live Activity rows)

| Type | From | Severity | data |
|---|---|---|---|
| `session.started` | SessionStart | info | source, model?, title?, cwd |
| `session.ended` | SessionEnd | info | reason |
| `session.process_lost` | liveness | warning | last_status |
| `session.process_changed` | hook from new pid | notice | old_pid, new_pid |
| `session.discovered` | transcript stat | debug | path_mtime |
| `prompt.submitted` | UserPromptSubmit | info | length, preview? (off by default) |
| `tool.started` | PreToolUse | info | tool, summary, detail(minimised) |
| `tool.succeeded` | PostToolUse | debug | tool, duration_ms? |
| `tool.failed` | PostToolUseFailure | warning | tool, error_preview (≤200, redacted) |
| `permission.requested` | PermissionRequest | notice | request_id, tool, summary, hold_seconds |
| `permission.delivered` | arbiter | notice | request_id, kind, device |
| `permission.outcome` | arbiter (correlation) | info | request_id, outcome (succeeded/failed/unknown) |
| `permission.released` | arbiter | notice | request_id, reason |
| `permission.abandoned` | arbiter | warning | request_id, reason |
| `permission.auto_denied` | PermissionDenied | warning | tool |
| `mode.changed` | any event whose permission_mode differs | notice | from, to |
| `attention.needed` | Notification | notice | kind (idle_prompt, agent_needs_input, elicitation_dialog, permission_prompt, …), message preview |
| `turn.completed` | Stop | info | message_preview? (≤200, local only, default on) |
| `turn.failed` | StopFailure | warning | error_type |
| `subagent.started` / `subagent.completed` | SubagentStart/Stop | info | agent_id, agent_type |
| `context.compacting` | PreCompact | debug | trigger |
| `context.compacted` | SessionStart(source=compact) | debug | — (session unchanged) |
| `cwd.changed` | CwdChanged | debug | cwd |
| `git.changed` | git collector | info | branch, dirty counts, ahead/behind, operation |
| `check.started` / `check.finished` / `check.observed` | checks | info / warning on fail | check_id, state, exit_code |
| `daemon.started` / `daemon.stopping` / `daemon.crash_recovered` / `daemon.wake_detected` | daemon | info/warning | version, slept_seconds |
| `hook.parse_error` / `claude.unknown_event` | adapter | warning | hook, missing_fields / name |
| `device.paired` / `device.revoked` / `device.approval_rekeyed` | auth | notice | device name, key purpose |
| `device.signature_rejected` | auth | warning | device, reason (bad_signature, wrong_key, challenge_expired, input_changed) |
| `push.registration_invalidated` | apns | warning | kind, reason |
| `liveactivity.started` / `liveactivity.ended` | liveactivity | info | started_via / end_reason |

### 9.3 Tool input minimisation (applied in the adapter, before storage)

| Tool | Kept | Dropped |
|---|---|---|
| Bash / PowerShell | `command` (≤ 1000 chars, secret-redacted), `description`, `run_in_background` | — |
| Edit / Write / NotebookEdit | `file_path` | `old_string`, `new_string`, `content`, cell source |
| Read | `file_path`, offset/limit | — |
| Grep / Glob | `pattern`, `path`, `glob` | — |
| WebFetch | URL host + path (no query) | prompt, query string |
| WebSearch | query (≤ 120) | — |
| Agent / Task | `subagent_type`, description (≤ 120) | prompt |
| mcp__* | server + tool name, top-level arg keys only | arg values |
| Anything else | tool name, top-level keys | values |

Secret redaction regex set (bearer tokens, `AKIA…`, `ghp_…`, `sk-…`, `xox…`, PEM blocks, `password=`, `token=`, URLs with `user:pass@`) replaces matches with `«redacted»`. Applied to every stored string field and to `raw_hook_events.frame`.

The permission request display needs the full command; it's shown from the same minimised form (Bash commands are kept). File edits show path only plus "N lines changed" if derivable without storing content (it isn't, so path only). If you need to see the diff, "Open in Claude app" is one tap; RC shows diffs.

---

## 10. API · CHANGED (native iOS: §10.1, §10.2 audit row, §10.3, §10.4 auth line)

Base: `https://<mac>.<tailnet>.ts.net/api/v1`. All responses JSON. Errors: `{"error":{"code":"conflict","message":"…","current":{…}}}`. Every request except `/auth/pair`, `/auth/challenge` and `/auth/session` carries `Authorization: Bearer <access token>`. No cookies.

### 10.1 Auth endpoints

| Method | Path | Auth | Notes |
|---|---|---|---|
| POST | `/auth/pair` | pairing code | body `{code, device_name, model, os_version, app_version, device_key:{public_key, access_control}, approval_key:{public_key, access_control}, proofs:{device_sig, approval_sig}}`. Each proof signs `"vector-pair-v1|"+code+"|"+sha256(public keys)` with its own key (the approval proof triggers Face ID, proving the gated key works). Returns `{device_id, scopes, push_key}` — `push_key` is the 32-byte AES-GCM key for the Notification Service Extension, delivered once over TLS. |
| POST | `/auth/challenge` | none | body `{device_id, purpose:"session"}` → `{challenge, expires_at}` (60 s). Rate-limited per device and IP. |
| POST | `/auth/session` | device-key signature | body `{device_id, challenge, issued_at, signature}` where the signature is over `"vector-session-v1|"+device_id+"|"+challenge+"|"+issued_at` → `{access_token, expires_at}` (15 min). There is no refresh token: the phone re-signs a challenge when the token expires. |
| POST | `/auth/rekey-approval` | bearer + rekey code from `vector pair --rekey-approval` | body `{code, approval_key, proof}` → revokes the old approval key, registers the new one |
| POST | `/auth/logout` | bearer | revokes the current access token |
| GET | `/auth/me` | bearer | device, scopes, key status (`approval_key: active|revoked`), token expiry |

### 10.2 Read endpoints (scope `observe`)

| Method | Path | Returns |
|---|---|---|
| GET | `/snapshot` | everything the Home screen needs: sessions (non-ended + ended last 24 h), pending permissions, health, `last_seq` |
| GET | `/sessions?status=&project=&cursor=` | paginated |
| GET | `/sessions/{id}` | session + subagents + mode observations (last 20) + pending permissions + project git + latest checks |
| GET | `/sessions/{id}/events?before_seq=&limit=` | paginated history |
| GET | `/events?type=&project=&before_seq=&limit=` | global feed |
| GET | `/permissions?state=pending\|recent` | inbox |
| GET | `/permissions/{id}` | request (incl. `input_hash`) + decision + outcome; if pending and the device has `approve` scope, a fresh single-use decision `challenge` (§7.3.1) |
| GET | `/audit?before=&limit=&kind=` | audit records with signature verification status (decisions, auth events, device changes) |
| GET | `/projects` · `/projects/{id}` | with git state, checks, recent sessions |
| GET | `/checks/{check_id}/runs` | history |
| GET | `/health` | see §14 |
| GET | `/stream` | SSE (§10.4) |

### 10.3 Action endpoints

| Method | Path | Scope | Signature | Body |
|---|---|---|---|---|
| POST | `/permissions/{id}/decision` | approve | deny kinds: device or approval key; allow kinds: approval key (Face ID) | `{statement, signature, note?}` (§7.3.1) + `Idempotency-Key` |
| POST | `/checks/{check_id}/run` | checks | none | `{}` + `Idempotency-Key` |
| POST | `/checks/runs/{id}/cancel` | checks | none | — |
| POST | `/admin/challenge` | admin | — | `{action, target}` → `{challenge, expires_at}` (60 s) |
| PUT | `/projects/{id}/settings` | admin | approval key over `vector.admin` statement | `{settings, statement, signature}` — `pinned`, `pr_tracking`, `approval_policy` |
| PUT | `/settings/notifications` | admin | none | rules, quiet hours, lock-screen redaction, Live Activity preferences |
| PUT | `/settings/privacy` | admin | approval key over `vector.admin` statement | prompt preview, turn preview, Live Activity label mode, retention |
| POST · DELETE | `/push/apns` | observe | none | `{kind: "alert" or "la_push_to_start", token, environment, topic}` |
| POST · DELETE | `/push/live-activity` | observe | none | `{live_activity_id, activity_id, update_token, environment}`, sent when ActivityKit issues or rotates an update token |
| PUT | `/push/capabilities` | observe | none | `{notifications_authorized, time_sensitive_allowed, activities_enabled, frequent_pushes_enabled, apns_registered, remote_activity_available, foreground_stream}`; the app reports what the signed build and device actually allow, the daemon derives the alert route (§0.1) and adapts (§13). · CHANGED (rev 3) |
| GET | `/devices` | admin | none | — |
| DELETE | `/devices/{id}` | admin | approval key over `vector.admin` statement | — |

`vector.admin` statements have the same shape as decision statements with `"typ":"vector.admin"`, `"action"`, `"target"` and `"params_sha256"` (hash of the request body without the statement fields), and use a challenge from `/admin/challenge`.

There is no endpoint that accepts a command string, a prompt, a mode name outside `allow_accept_edits`, a file path to read, or a rule destination.

### 10.4 SSE protocol

```
GET /api/v1/stream            (Authorization: Bearer <access token>)
Last-Event-ID: 18230          (optional; or ?since=18230)

retry: 3000
id: 18231
event: ev
data: {<vector.event/1 envelope>}

id: 18232
event: ev
data: {...}

event: hb                      (every 15 s, no id)
data: {"t":"2026-10-05T08:41:17Z","last_seq":18232}

event: reset                   (since < oldest retained seq, or > last_seq)
data: {"reason":"gap","last_seq":18232}   → client refetches /snapshot then resumes from last_seq
```

Server keeps the stream read-only: the handler has no request body parsing and no command dispatch. Max 4 concurrent streams per device. Access-token expiry mid-stream → server sends `event: auth` and closes; the app signs a new session challenge and reconnects with `Last-Event-ID`. The app holds the stream only while in the foreground (§16.6).

### 10.5 Unix socket protocol (hook ↔ daemon)

NDJSON frames, max 1 MiB per line, protocol version `v:1`. Frame types: `hook` (one-way), `permission_request` (expects exactly one `permission_response`), `ping`/`pong` (used by `vector doctor`). Unknown `v` → daemon logs and closes; shim treats close as "no decision".

---

## 11. Security model · CHANGED (native iOS: T3/T8 threats; §11.2 device identity, sessions, approval proof, replay, data minimisation, at-rest and revocation rows; CSRF/Origin row removed; §11.3 checklist)

### 11.1 Threats considered

T1 someone on the internet; T2 another device on the tailnet (shared node, compromised laptop); T3 a stolen or borrowed iPhone (locked or unlocked); T4 another local process on the Mac; T5 a malicious repo (prompt injection makes Claude request dangerous tools); T6 Vector bugs (fail-open); T7 Apple/Tailscale/Anthropic infrastructure seeing content; T8 a cloned or tampered client replaying captured requests.

### 11.2 Controls

| Layer | Control | Threats |
|---|---|---|
| Reachability | Daemon listens on 127.0.0.1:7317 only. Exposure only through `tailscale serve` HTTPS on the tailnet. Funnel off (doctor-enforced). Tailscale ACL: only the owner's user may reach the Mac on 443. The only outbound connection the daemon opens is to APNs. | T1, T2 |
| Owner identity | Middleware requires `Tailscale-User-Login` header equal to configured `owner_login` for any request arriving via tailscale serve. Requests from loopback without the header are rejected (dev mode excepted, §18.2). | T2 |
| Device identity | Pairing requires a 10-character, 5-minute, single-use code shown only on the Mac (`vector pair`), scanned from a QR code. The phone generates two Secure Enclave P-256 keys and proves possession of both at pairing. Private keys never leave the Secure Enclave; the Keychain stores only the SE-encrypted `dataRepresentation`, usable on that phone's Secure Enclave alone. Device key: access control `.privateKeyUsage`, Keychain accessibility `AfterFirstUnlockThisDeviceOnly` (so the notification action can use it while the phone is locked-but-unlocked-since-boot). Approval key: `.privateKeyUsage + .biometryCurrentSet`, accessibility `WhenPasscodeSetThisDeviceOnly`. | T2, T3, T8 |
| Sessions | Short-lived bearer tokens (15 min) minted only by signing a single-use server challenge with the device key. No long-lived bearer secret exists on the phone; tokens live in memory. Token hash stored server-side; revocable. | T3, T8 |
| Scopes | `observe`, `approve`, `checks`, `admin`. Phone gets all four by default; `vector pair --scopes observe` for a read-only device. Enforced per route, unit-tested route table. | T2, T3 |
| Approval proof | Every Allow and every admin change requires an ECDSA signature by the approval key over a statement binding device, request, decision kind, input hash, a single-use challenge and a timestamp (§7.3.1). The Secure Enclave only produces it after Face ID matches the currently enrolled face; adding a new face or fingerprint invalidates the key (`.biometryCurrentSet`), so a borrowed phone with a newly enrolled face cannot approve. The server never accepts a client-reported biometric result. Deny requires a device-key signature only. | T3, T8 |
| Replay | Challenges are single-use, purpose-bound, target-bound and expire in ≤ 90 s; `issued_at` must be within ±120 s; idempotency keys return the original result rather than re-executing. | T8 |
| Structural separation | Read path (GET + SSE) has no mutating code; decisions only via a single POST handler that talks to the arbiter; arbiter accepts decisions only from that handler after signature verification. The hook socket accepts frames only from same-UID processes (`getpeereid` check). | T4, T6 |
| Fail-safe | Every error path returns "no decision" to Claude Code. Shim never prints partial JSON. Fuzzed. | T6 |
| Remote approval guardrails | `never_remote` tool patterns in config (you add e.g. `Bash(git push *)`); per-project `native_only`; no bulk approve; no Allow from notifications or the Live Activity; no rule persistence beyond session; mode switch limited to acceptEdits. | T5 |
| Data minimisation | No transcript reads; tool inputs minimised; secrets redacted. APNs alert content is AES-256-GCM encrypted with a per-device key and decrypted by the Notification Service Extension; Apple sees only "Vector" and ciphertext. Live Activity content is limited to counts, status codes, timestamps and a chosen project label (§13.3). Optional lock-screen redaction reduces alert bodies to the project label. | T7 |
| At rest (Mac) | SQLite in `~/Library/Application Support/Vector` (0700). FileVault is the at-rest control; Vector does not add its own DB encryption (stored data is already minimised). APNs `.p8` signing key and every device's push key live in the macOS Keychain, never in the DB or config. | T4 |
| At rest (iPhone) | App Group container files written with `NSFileProtectionCompleteUntilFirstUserAuthentication`; contains only the last snapshot (same minimised data the API returns). Keychain items are `ThisDeviceOnly` and excluded from backups. | T3 |
| Hardening | launchd agent runs as the user, no root. `ProcessType=Background`. HTTP server timeouts (read header 5 s, idle 120 s), body limit 64 KiB, per-device rate limit (60 req/min, 10 decisions/min, 10 challenges/min). `govulncheck` in CI. | T6 |
| Revocation | `vector devices revoke <id>` or Settings → Devices (signed admin action) revokes keys, access tokens, APNs registrations and ends the device's Live Activity immediately. `vector lockdown` revokes everything and sets all projects `native_only`. Biometry change → approval key unusable on the phone → `vector pair --rekey-approval`. | T3 |

T4 note: a local process running as you can already run `claude` itself, read your repos and edit `~/.claude/settings.json`, so Vector does not try to defend against same-user local code beyond not making things easier (no unauthenticated loopback API; socket is same-UID and accepts only hook frames, which can only request decisions, never make them).

App Attest (DCAppAttestService) was considered and rejected: it proves a genuine app binary to a server at scale, but here the pairing code (shown only on the Mac) plus Secure Enclave keys already bind exactly one physical phone, and adding Apple attestation-chain verification to the daemon is complexity without a threat it uniquely removes.

### 11.3 Security checklist (release gate)

- [ ] `lsof -iTCP -sTCP:LISTEN -P | grep vector` shows only `127.0.0.1:7317`.
- [ ] `tailscale serve status --json` shows no Funnel; `vector doctor` fails otherwise.
- [ ] Every route in the router table has an explicit scope; test fails on unscoped route.
- [ ] Decision endpoint rejects: no token (401), observe-only (403), allow signed with device key (422 `wrong_key`), bad signature (422), reused or expired challenge (410), challenge for another request or device (422), `input_hash` mismatch (422 `input_changed`), skewed `issued_at` (422), replayed idempotency key with different body (422), decided request (409).
- [ ] A signature from a revoked key is rejected; `vector audit verify` still verifies historical decisions made before revocation.
- [ ] Shim: fuzzed stdin (random bytes, huge JSON, slow socket, daemon killed mid-hold) never prints anything other than one valid decision object or nothing; never exits non-zero.
- [ ] Redaction tests over a corpus of secret formats in commands, URLs and error text, applied to events, permission summaries, raw frames, check output tails, push plaintext before encryption.
- [ ] APNs alert payloads on the wire contain no plaintext beyond the placeholder title (test inspects the bytes handed to the HTTP client).
- [ ] Live Activity `content-state` schema contains only the allowed fields (counts, status codes, timestamps, label); test fails if any string field outside `label` is added; payload ≤ 4 KB with maximum rows.
- [ ] No code path writes `destination` other than `"session"`; grep test + unit test.
- [ ] No code path emits `setMode` other than `acceptEdits`; same.
- [ ] Revoked device receives no further APNs pushes and its Live Activity is ended.
- [ ] iOS: approval key creation fails closed if biometry isn't enrolled (no silent fallback to passcode); Keychain items are `ThisDeviceOnly`.
- [ ] `go-licenses check` passes allowlist (MIT, BSD-2/3, Apache-2.0, ISC); iOS app has no third-party dependencies.

---

## 12. Git and checks

### 12.1 Git collector

- Trigger: `git.changed` debounce 2 s after any `tool.succeeded` for Edit/Write/Bash in that repo, after `session.started`, and every 30 s for repos with a `working` session, 5 min for other repos with sessions in the last 24 h.
- Command (exec, no shell, `GIT_OPTIONAL_LOCKS=0`, `GIT_TERMINAL_PROMPT=0`, timeout 5 s, `nice 10`): `git -C <root> status --porcelain=v2 --branch --untracked-files=normal -z`; `git -C <root> log -n 10 --format=%H%x00%s%x00%ct`; operation detection by checking `.git/MERGE_HEAD`, `rebase-merge/`, `rebase-apply/`, `CHERRY_PICK_HEAD`, `BISECT_LOG`.
- Repo discovery: `git -C <cwd> rev-parse --show-toplevel --git-common-dir` on first sight of a cwd; cached.
- PR/CI (only when `projects.pr_tracking = 1`): `gh pr view --json number,state,reviewDecision,statusCheckRollup` every 5 min while a session is active; requires `gh auth status` OK; failure recorded in `git_states.error`, never retried faster.

### 12.2 Checks

Config (Mac only — `~/Library/Application Support/Vector/config.toml`):

```toml
[[project]]
path = "~/dev/mil"
name = "MIL"
pr_tracking = true

  [[project.check]]
  name = "test"
  kind = "test"
  argv = ["npm", "test", "--silent"]
  timeout_s = 600

  [[project.check]]
  name = "typecheck"
  kind = "typecheck"
  argv = ["npx", "tsc", "--noEmit"]
  timeout_s = 300
```

- Runs via `exec` with the project dir as cwd, the user's login environment captured once at daemon start (`/bin/zsh -lc env`, stored in memory), stdin closed, stdout+stderr merged into a ring buffer (8 KiB tail kept, redacted), process group killed on timeout/cancel.
- Concurrency: one run per project at a time; queue depth 1 per check (a second trigger while queued is a no-op returning the queued run).
- Phone can trigger only `check_id`s that exist in config and have `remote_trigger = true`. Config reload is CLI-only (`vector checks reload`) — the phone cannot edit argv.
- Passive observation: when `tool.started` for Bash matches any configured check's argv prefix in that project, Vector records a `check_runs` row with `trigger='observed_claude'`, state `observed`, and finishes it with `tool.succeeded`/`tool.failed` (meaning of failure per E8). These are shown as "Claude ran tests · ok/failed (unverified exit code)" and never override a real run's status.
- Notifications: push on `failed` / `timed_out` for phone- or schedule-triggered runs; observed runs don't push.

---

## 13. Notifications, Live Activity and widgets · CHANGED (native iOS: whole section rewritten)

Web Push and VAPID are removed. **Remote delivery uses APNs sent directly from the daemon and exists only for devices on alert route `apns` (§0.1). On the free Personal Team nothing in §13.1–§13.4 or the NSE runs on a device; it is built and tested against `fakeapns` and activates when a device reports the route. For route `foreground`, §13.7 applies.** · CHANGED (rev 3)

### 13.1 APNs transport (daemon, `internal/apns`)

- Token-based authentication (VERIFIED requirements): ES256 JWT with header `{alg: ES256, kid: <Key ID>}` and claims `{iss: <Team ID>, iat}`; refreshed every 40 minutes (Apple requires refreshing no more than once per 20 minutes and no less than once per 60 minutes; a token older than one hour is rejected with `403 ExpiredProviderToken`).
- Signing key: the `.p8` file is imported once with `vector apns import --env production|sandbox AuthKey_XXXX.p8` into the macOS Keychain and the file is deleted. Environment-specific keys are used (Apple recommends separate Sandbox and Production keys).
- Endpoints: `https://api.push.apple.com` (production, TestFlight builds) and `https://api.sandbox.push.apple.com` (Xcode development builds). The environment is stored per registration; the daemon keeps one HTTP/2 connection per environment (Go `net/http` negotiates HTTP/2 over TLS).
- Request headers: `authorization: bearer <jwt>`, `apns-push-type` (`alert` or `liveactivity`), `apns-topic` (bundle ID, or `<bundle ID>.push-type.liveactivity`), `apns-priority` (10 or 5), `apns-expiration`, `apns-collapse-id` where used.
- Response handling: 200 → record `apns-id`; 400 `BadDeviceToken` / 410 `Unregistered` → invalidate the registration; 403 `ExpiredProviderToken` → regenerate JWT and retry once; 403 `InvalidProviderToken` → mark APNs unhealthy (key revoked or wrong IDs), surface in Health; 413 → resend with reduced body; 429 `TooManyRequests` → exponential backoff per token; 5xx/network → retry at 1 s, 5 s, 30 s.

### 13.2 Alert notifications

| Kind | Default | Trigger | Collapse ID | Interruption level | Suppression |
|---|---|---|---|---|---|
| permission_needed | on | request enters `pending` with hold > 0 | `perm-<request_id>` | time-sensitive | never suppressed by quiet hours (configurable) |
| permission_resolved | on | a request this phone was alerted about resolves | `perm-<request_id>` (replaces the alert) | passive | — |
| turn_completed | on for turns ≥ 2 min | `turn.completed` where turn duration ≥ threshold | none | active | presence, quiet hours |
| turn_failed | on | `turn.failed` | none | active | quiet hours |
| session_lost | on | `session.process_lost` while working/awaiting | `lost-<session_id>` | active | quiet hours |
| check_failed | on | non-observed check failed/timed out | none | active | quiet hours |
| daemon_crash | on | crash recovered | `crash` | active | rate 1/h |

Payload on the wire (Apple sees only this):

```json
{
  "aps": {
    "alert": { "title": "Vector", "body": "New update" },
    "mutable-content": 1,
    "category": "PERMISSION",
    "thread-id": "01JA9Y…",
    "interruption-level": "time-sensitive",
    "badge": 2
  },
  "vector": { "v": 1, "n": "<base64 nonce>", "c": "<base64 AES-256-GCM ciphertext>" }
}
```

The ciphertext decrypts (with the per-device push key, AAD = `"vector-push-v1|"+device_id`) to `{"k":"permission_needed","t":"Permission needed · MIL","b":"Bash: npm install zod","u":"vector://permissions/01JA…","rid":"01JA…","counts":{"working":1,"awaiting":1}}`.

The Notification Service Extension runs because the payload has `mutable-content: 1` and an alert (VERIFIED conditions), reads the push key from the shared Keychain group, replaces title and body, writes `counts` into the App Group snapshot and asks WidgetKit to reload timelines. It has about 30 seconds; on failure or timeout the placeholder is shown (VERIFIED behaviour) — content never leaks in plaintext. With lock-screen redaction on, the encrypted body itself is reduced to the project label.

Categories and actions registered by the app:

- `PERMISSION`: **Deny** (`.destructive`, `.authenticationRequired`) — handled in the background by the app: mint session token with the device key → fetch decision challenge → sign deny statement → POST. If any step fails, the app posts a local notification "Couldn't deny — open to review" and the hold-and-release backstop applies. **Review** (`.foreground`) — opens `PermissionDetailView`.
- `SESSION`, `CHECK`: **Open** (`.foreground`) and, for sessions with a bridge ID, **Open in Claude** (`.foreground`, opens the Remote Control link).

Badge: number of pending permission requests plus sessions in `needs_input`; sent on every alert and recomputed by the app on foreground.

Time Sensitive interruption level requires the Time Sensitive Notifications capability (route `apns`, paid program only). On the free team alerts use `.active`, the app reports `time_sensitive_allowed=false`, and no Focus-bypass is promised. Critical Alerts are not used.

### 13.3 Live Activity (ActivityKit remote updates)

One aggregate Live Activity per phone, `VectorActivity`.

```swift
struct VectorAttributes: ActivityAttributes {
    let mcActivityID: String        // live_activities.id
    let macName: String             // e.g. "MacBook" (configurable label)
    struct ContentState: Codable, Hashable {
        let v: Int                  // 1
        let working: Int
        let awaiting: Int           // pending permission requests
        let needsInput: Int
        let failed: Int             // errored + lost in the last hour
        let rows: [Row]             // at most 3, most urgent first
        let updatedAt: Date
        struct Row: Codable, Hashable {
            let label: String       // project label per privacy mode; "" when mode = none
            let status: String      // "working" | "awaiting" | "needs_input" | "failed" | "idle"
            let since: Date
        }
    }
}
```

Content rules (enforced by a server-side schema test, §11.3): no commands, paths, branches, file names, tool names, prompts or message text. `label` follows `privacy.live_activity_labels`: `name` (project name, default), `alias` (per-project alias from config) or `none` (rows show status only). Maximum encoded size with 3 rows is well under the 4 KB limit for static plus dynamic data (VERIFIED limit).

Lifecycle:

| Step | Mechanism | Rule |
|---|---|---|
| Start | Push-to-start (`event: start`, `attributes-type`, `attributes`, required `alert`, `input-push-token: 1`) to the `la_push_to_start` token | When presence is away for ≥ `presence_idle_seconds`, the device has activities enabled, and ≥ 1 session is `working`, `awaiting_permission` or `needs_input`. The required start alert is used as the "you have active sessions" notice. If the app is in the foreground it starts the activity locally instead. |
| Token | ActivityKit wakes the app on push-to-start and issues an update token; the app POSTs it to `/push/live-activity` | Token rotations are posted too; the previous token is invalidated. |
| Update | `event: update`, `content-state`, `stale-date`, `timestamp` | Coalesced: at most one update per 30 s per activity, skipped if `content_hash` is unchanged. Priority 10 only when `awaiting` or `needsInput` changes from 0 to >0 or back; everything else priority 5 (documented not to count toward the budget). Heartbeat update every 5 min at priority 5 even if unchanged. |
| Stale | `stale-date = now + 6 min` on every update | If the Mac sleeps, loses network, or the daemon dies, updates stop and the Lock Screen view switches to "Mac not reporting since 14:02" when `isStale` becomes true. This is the Lock Screen signal for "Mac unreachable". |
| End | `event: end` with final state and `dismissal-date = now + 15 min` | When all sessions are idle or ended for 10 min, or presence has been active for 5 min, or the device is revoked. |
| Rotate | end + push-to-start | At 7 h 45 min, because the system ends a Live Activity after 8 hours (VERIFIED). |
| User dismissal | app observes `.dismissed` via `activityStateUpdates` on next run and reports it | Daemon does not restart an activity for that device until the next "away episode" (presence active then away again). |

If `frequent_pushes_enabled` is false (reported by the app via `/push/capabilities`), the coalescing interval rises to 120 s. If APNs returns 429 for the activity token, the interval doubles up to 10 min.

Interactivity: the Live Activity has one button-free tap target that deep-links to the Inbox if anything is awaiting, else to Sessions. No App Intent buttons: decisions require the full request on screen and Face ID, which a Live Activity cannot host.

iPhone 12 has no Dynamic Island; the Lock Screen presentation (and the banner for updates that carry an alert) is the only presentation the owner will see. The compact, minimal and expanded presentations are still implemented because ActivityKit requires all presentations (VERIFIED), kept trivial.

### 13.4 Widgets (WidgetKit)

- **Lock Screen accessory widgets**: `accessoryRectangular` ("2 waiting · 1 working · 14:02") and `accessoryInline` ("Vector: 2 waiting").
- **Home Screen**: one `systemSmall` widget with the same counts and the most urgent project label.
- Data source: `snapshot.json` in the App Group container, written by the app (on every SSE batch while foreground), by the NSE (counts from each decrypted alert), and by a `BGAppRefreshTask` that fetches `/snapshot` opportunistically. Widgets never fetch from the network themselves.
- Every widget shows the snapshot time. If the snapshot is older than 30 minutes it shows "as of 13:10" in the secondary colour rather than pretending to be live.
- Tap → app deep link (`vector://inbox` or `vector://sessions`).

### 13.5 Interaction with Remote Control's own pushes

RC's "Push when actions required" will also fire when the native dialog appears. Because Vector holds first and only releases to native on timeout/presence, you get Vector's alert first and RC's push only if you didn't answer Vector. Recommended setup (docs/setup.md): keep RC's "actions required" push on as the backstop.

### 13.6 "Mac unreachable"

Not an alert push: a sleeping or offline Mac can't send one, and no third machine watches it. Two signals instead: the Live Activity goes stale on the Lock Screen within 6 minutes of the last update (§13.3), and the app shows a red banner when the stream has had no heartbeat for 45 s or `/health` fails, with the last-seen time.

---

### 13.7 Free-team behaviour: route `foreground` · CHANGED (rev 3)

- The app holds the SSE stream only while active (§16.6). While active it turns `permission.requested`, `turn.failed`, `session.process_lost`, `check.finished` (failed) and `daemon.crash_recovered` events into **local notifications** with the same categories and actions as §13.2 (`PERMISSION`: Deny `.destructive` + `.authenticationRequired`, Review `.foreground`; OBSERVED to work as local notifications; background Deny signs in ~25 ms). Interruption level is `.active`.
- Local notification text is rendered on the phone from the event, so no payload encryption or NSE is involved.
- **Live Activity**: the app starts a local activity when it becomes active and sessions are live, and updates it from the stream (coalesced to at most one update per 5 s locally; no push budget applies). While the app is suspended the activity cannot be updated; its `stale-date` (now + 6 min on every update) turns it into "Mac not reporting since hh:mm", which on this route also means "app not receiving". Content rules (§13.3) are unchanged.
- **Widgets**: App Group snapshot written by the active app and opportunistically by `BGAppRefreshTask`; the 30-minute "as of" rule applies.
- **Closed app:** no Vector alert. Remote Control's own push ("Push when actions required") is the alert; `docs/setup.md` and Settings → Connection say so.
- Permission holds on this route exist only while the stream is open: backgrounding ends the route (heartbeat > 20 s), so new requests get hold 0 and in-flight holds end by the normal timeout.

## 14. Connection health · CHANGED (native iOS: push block)

`GET /health` (and on the stream as part of `hb`):

```json
{
  "daemon": {"version":"1.0.0","started_at":"…","uptime_s":86400,"db":"ok","spool_pending":0},
  "mac": {"last_wake_at":"…","presence":"away","hid_idle_s":1840,"on_ac":true},
  "tailscale": {"serve":"ok","funnel":false,"magicdns":"mbp.tail1234.ts.net"},
  "claude": {"version":"2.1.29x","hooks_installed":true,"hooks_missing":[],"parse_errors_24h":0,"unknown_events_24h":0},
  "sessions": {"live":3,"working":1,"awaiting_permission":1,"lost":0},
  "push": {"routes": {"apns": 0, "foreground": 1, "none": 0},
           "apns": {"production":"not_configured","sandbox":"not_configured","jwt_age_s":null},
           "alert_registrations":0,"last_success_at":null,"failures_24h":0,
           "live_activity":{"state":"local_active","started_via":"app","last_update_at":"…","rotate_at":null}}
}
```

Client-side connection states: `live` (stream open, hb < 20 s), `reconnecting` (backoff 1, 2, 5, 10, 30 s), `stale` (no hb 45 s — red banner "Mac not reachable since 14:02"), `auth_required`.


---

## 15. Failure handling · CHANGED (native iOS: rows marked †)

| Failure | Detection | Immediate behaviour | Recovery | What the phone shows | Persisted |
|---|---|---|---|---|---|
| Mac sleeps | Phone: no hb 45 s; Live Activity passes its stale date. Daemon: wall/mono clock gap on wake | Claude, RC and Vector all pause. Pending holds expire on wake → released to native (shim deadline uses monotonic time, so it may fire late; fine) | On wake: liveness sweep, `daemon.wake_detected`, git refresh, Live Activity update | Lock Screen: "Mac not reporting since …" (stale Live Activity). App: banner, then after wake a feed entry "Mac was asleep 42 min" | wake event |
| Mac loses internet † | Phone: no hb; daemon: APNs connection errors | Local Claude keeps working; hooks keep ingesting; APNs sends queue with retry | Retries; failed notifications marked; RC interactive sessions reconnect themselves | Stale Live Activity; app banner | notification failures |
| iPhone disconnects / offline | Daemon: SSE closed; APNs accepts but device unreachable | Holds expire → native prompt (+ RC push) | On reconnect: `Last-Event-ID` resume or `reset` → snapshot | Inbox shows released items as "Answered in terminal / timed out" | all |
| Tailscale down (either side) | App: request fails with network error; `vector doctor` on Mac | Same as offline. APNs alerts still arrive (they don't use the tailnet), but any action needs the tailnet | Tailscale reconnects; nothing Vector-specific | "Can't reach your Mac over Tailscale — open the Tailscale app" with a button that opens it | — |
| Phone locked during a hold † | — | Alert arrives on Lock Screen; Deny action requires unlock (`.authenticationRequired`); Review opens the app after unlock | — | Normal alert | —; on route `foreground` the phone can only be reached while the app is open, so a locked/closed phone means no hold (§13.7) |
| Claude Code crashes | PID liveness (≤ 10 s) | Session → `lost`; pending holds for it abandoned (shim already gone) | If you resume, new events re-bind | "Session lost" alert if it was working | session events |
| Claude session exits normally | SessionEnd | `ended(reason)` | — | Moves to "Ended today" | yes |
| Daemon crashes | launchd restarts (KeepAlive, ThrottleInterval 5); next start sees no clean_shutdown | Shims: socket refused → spool (events) or no decision (permissions) | Spool replay, liveness sweep, pending → released(daemon_restart), crash alert, Live Activity update | Brief "reconnecting", then normal; feed shows "Vector restarted" | daemon_runs, spool replayed |
| Phone goes offline mid-decision | URLSession error | Request stays pending until expiry | App retries the same `Idempotency-Key` and the same signed statement while the challenge is valid; after expiry it fetches a new challenge, which needs a new signature (new Face ID for Allow) | "Couldn't send — retrying" then the true final state | decision or release |
| Permission request times out | arbiter timer | Released to native | `permission_resolved` alert replaces the original | "Timed out — answer in Claude app" + deep link | release_reason=timeout |
| Multiple permission requests | — | Independent holds, independent alerts (distinct collapse IDs) | — | Inbox list, oldest-expiring first, tab badge and app icon badge | each row |
| SSE drops | client stream error | Exponential reconnect while foreground | `Last-Event-ID` | Small "reconnecting" pill, data stays visible | — |
| Database unavailable (locked, disk full, corrupt) | write error / `PRAGMA quick_check` hourly | Arbiter switches to **degraded mode**: permission requests get hold 0 (native); events go to spool; API returns 503 for writes, reads serve last in-memory snapshot | Disk-full: alert + retry every 30 s. Corrupt: rename DB to `.corrupt-<ts>`, start fresh, keep audit export of the old file when readable | "Vector degraded: storage error" banner | spool |
| Claude Code changes hook schema | adapter: `hook.parse_error`, `unknown_fields`, `claude.unknown_event`; `vector doctor` compares `claude --version` to tested range | Unknown/broken events still stored raw (72 h); required-field failure for PermissionRequest → no decision (native) | Ship a new adapter; raw frames allow replay through it | Health card "Claude Code 2.x.y not yet verified — 12 parse errors" | raw frames |
| Hook not installed / removed by another tool | doctor + "no events from a running claude process" heuristic | — | `vector install` re-merges | Health warning | — |
| APNs token invalid (400/410) † | APNs response | Registration invalidated | App re-registers on next launch (`registerForRemoteNotifications` always on launch) | Settings → Notifications shows "Re-registering…" | registration row; route `apns` only |
| APNs key revoked or wrong IDs (403 InvalidProviderToken) † | APNs response | All alerts and Live Activity updates stop; hold still applies only if an alert was delivered — the arbiter treats "no deliverable alert route" as hold 0 | `vector apns import` with a new key; `vector doctor` explains | Health: "APNs: key rejected" | health state; route `apns` only |
| App backgrounded or suspended on route `foreground` · CHANGED (rev 3) | Stream heartbeat stops (> 20 s) | Route becomes `none`: new permission requests get hold 0; in-flight holds expire normally; local Live Activity goes stale | App returns to foreground: reconnect with `Last-Event-ID`, route returns | Stale Live Activity; Remote Control push is the alert | — |
| Notifications disabled or Time Sensitive off on the phone † | App reports via `/push/capabilities` | If alerts aren't authorised, hold is 0 (native prompt immediately) — Vector never holds a request the owner can't be told about | Owner re-enables in iOS Settings | Settings shows exactly which permission is missing, with a button to iOS Settings | capabilities; Time Sensitive is unavailable on the free team and is not an error there |
| Live Activities disabled or dismissed † | `/push/capabilities`; `.dismissed` state | No push-to-start until re-enabled / next away episode | — | Settings shows status | live_activities row; on the free team the app restarts a local activity when it becomes active again, unless the user dismissed it this away episode |
| Live Activity throttled (429) † | APNs response | Coalescing interval doubles up to 10 min | Resets after 1 h without 429 | Live Activity updates less often; still accurate when it updates | —; route `apns` only |
| Biometry changed (new face/fingerprint enrolled) † | Secure Enclave refuses the approval key; app reports `approval_key: unusable` | Allow buttons disabled; Deny still works with the device key | `vector pair --rekey-approval` on the Mac, scan in app | "Approvals are off because Face ID changed. Re-enable at your Mac." | device_keys revoked_reason=biometry_changed |
| Phone replaced / restored from backup † | Keychain items are `ThisDeviceOnly`, so keys are absent | App starts unpaired | `vector devices revoke` old device, `vector pair` new | Pairing screen | — |
| Development profile expires (every 7 days on the free team) † | App won't launch | No client | Re-sign and reinstall (`make ios-dev`, §18.5); daemon and data unaffected. Settings → Connection and `vector doctor` show the profile expiry date and warn 24 h ahead. | Pairing and keys survive a reinstall with the same bundle id only if the Keychain items are preserved; otherwise re-pair | — |
| Clock skew phone vs Mac | `issued_at` check (±120 s) | Signed requests rejected with `clock` | App shows "Phone clock is off by N s" | server always uses its own clock for display | audit |

---

## 16. iPhone app (SwiftUI) · CHANGED (native iOS: whole section rewritten)

### 16.1 Targets and shared code

| Target | Purpose | Key frameworks |
|---|---|---|
| `Vector` (app) | All screens, pairing, signing, SSE, APNs registration, notification action handling, BG refresh | SwiftUI, Observation, CryptoKit, LocalAuthentication, UserNotifications, ActivityKit, BackgroundTasks, AVFoundation (QR) |
| `VectorWidgets` (widget extension) | Live Activity (`ActivityConfiguration`), Lock Screen and Home Screen widgets | WidgetKit, ActivityKit, SwiftUI |
| `VectorNotificationService` (NSE) | Decrypt alert payloads, update App Group snapshot counts, reload widget timelines | UserNotifications, CryptoKit, WidgetKit |
| `VectorKit` (local Swift package) | Models (mirror of API types), API client, SSE parser, statement builder, key store, push-payload crypto, App Group snapshot store, `VectorAttributes` | Foundation, CryptoKit, Security |

Shared: App Group `group.<bundle prefix>.vector` (snapshot file), Keychain access group `<team>.<bundle prefix>.vector` (device key blob, push key; the approval key blob is app-only). Swift 6 strict concurrency. Deployment target iOS 18.0. No third-party packages.

Entitlements / capabilities (free Personal Team baseline, all OBSERVED to sign and run): App Groups, Keychain Sharing (wildcard group `<team>.*`). Added only when the build is signed by a paid team (capability detection, §0.1): Push Notifications, Time Sensitive Notifications, Background Modes (remote notifications). `Info.plist`: `NSSupportsLiveActivities = YES`, `NSSupportsLiveActivitiesFrequentUpdates = YES`, `NSFaceIDUsageDescription`, `NSCameraUsageDescription` (QR pairing), `BGTaskSchedulerPermittedIdentifiers`, `UIBackgroundModes = fetch`. · CHANGED (rev 3)

### 16.2 Constraints that shape the UI (iPhone 12)

- 390 × 844 pt, notch, no Dynamic Island (Live Activity shows on the Lock Screen and as a banner for alerting updates — VERIFIED behaviour for non-Dynamic-Island devices).
- Thumb zone: primary actions in the bottom 40 %. Touch targets ≥ 44 × 44 pt. Allow and Deny separated by ≥ 24 pt, Deny on the left. Allow is never the default-focused control.
- Supports Dynamic Type up to accessibility sizes (layouts switch from rows to stacks), VoiceOver labels on every status indicator, Reduce Motion respected, light/dark per system.
- One accent colour; status colours only: green working, amber needs you, red failed/lost, grey idle/ended. Status is never conveyed by colour alone (text label always present).

### 16.3 Information architecture

`TabView` with five tabs, each a `NavigationStack`:

```
Sessions   SessionsView → SessionDetailView → EventDetailView
Inbox      InboxView → PermissionDetailView              (badge = pending + needs_input)
Activity   ActivityView (filters) → SessionDetailView
Projects   ProjectsView → ProjectDetailView → CheckHistoryView
Settings   SettingsView → DevicesView · KeysView · NotificationsSettingsView · LiveActivitySettingsView
                       · PrivacyView · ApprovalPolicyView (read-only) · ConnectionView · AuditView → AuditDetailView
Modal      PairingView (scanner) · RekeyApprovalView · ConnectionBanner (overlay)
```

Deep links (`vector://`): `vector://inbox`, `vector://permissions/<id>`, `vector://sessions/<id>`, `vector://projects/<id>`, `vector://settings/notifications`. Remote Control links open `https://claude.ai/code/<bridge id>` with `openURL`, which iOS routes to the Claude app as a universal link if it claims that URL (INFERRED; E7).

### 16.4 Screens

**Sessions** — one row per live session, sorted: awaiting_permission, needs_input, errored, working, idle, then a collapsed "Ended today" section.

```text
● MIL                         working  12m
  main ↑2 · 3 changed · Mode: Manual
  Bash: npm test
```
Swipe action: "Open in Claude". Top: connection pill (Live / Reconnecting / Mac not reachable since …). Pull to refresh = snapshot refetch.

**Session detail** — header (project, branch, title, status, duration, mode "as of"), pending permission card pinned on top, current activity, subagents (running/completed/partial), Git block (branch, ahead/behind, changed files disclosure, operation warning), Checks block (last result per check, Run button), recent events (50, load more). Toolbar button "Open in Claude".

**Inbox** — pending requests with countdown (`Text(timerInterval:)`), then "Needs input" sessions (idle prompt, AskUserQuestion, elicitation), each with "Open in Claude" because answering those is Remote Control's job. Resolved items from the last hour greyed with outcome.

**Permission detail** — layout in §7.5. Allow triggers the Face ID sheet via the Secure Enclave key access (the reason string names project and tool). Successful decision → haptic, and the view shows the server's confirmed state (never an optimistic "Allowed").

**Activity** — reverse-chronological normalized events; filter chips (project, type, severity). Tap → session detail scrolled to the event.

**Projects** — list with health dot (worst of: conflicts, failed check, PR checks failing, dirty+behind). Detail: Git, PR (if enabled), checks with Run, sessions in this project.

**Audit** — decisions, auth events and device changes from `/audit`, each with "signature verified" / "rejected: reason". Detail shows the statement fields, key purpose and device.

**Settings** — Devices (this phone, scopes, last seen; revoke others — signed admin action), Keys (device key and approval key status; re-key flow), Notifications (iOS authorisation state, Time Sensitive state, quiet hours, lock-screen redaction, which kinds alert), Live Activity (on/off, label mode, current state), Privacy, Approval policy (read-only mirror of the Mac config, including `never_remote`), Connection (health detail, Tailscale, Claude Code version, APNs status).

### 16.5 State and data flow

```
VectorKit.APIClient ── /snapshot, REST ──┐
VectorKit.SSEClient ── /stream ──────────┼─► AppStore (@Observable, @MainActor)
NSE (counts) ── App Group snapshot ──┘        │  normalized entities, applies events by seq (idempotent)
                                              ├─► SwiftUI views
                                              └─► SnapshotStore (App Group JSON) ─► WidgetCenter.reloadAllTimelines()
```

- `AppStore` is the single source for views; no view fetches its own live data.
- `SessionAuth` actor owns the access token: on 401 or expiry it requests a challenge, signs with the device key, retries once.
- `Signer` wraps the two Secure Enclave keys: `deviceSign(_:)` (no UI) and `approvalSign(_:reason:)` (presents Face ID via `LAContext`). Approval-key creation uses `SecAccessControlCreateWithFlags(… [.privateKeyUsage, .biometryCurrentSet])`; creation fails closed if biometry isn't enrolled.
- `LiveActivityCoordinator` observes `Activity<VectorAttributes>.pushToStartTokenUpdates`, `activityUpdates`, each activity's `pushTokenUpdates` and `activityStateUpdates`, and posts tokens/state to the daemon. On foreground it reconciles: ends activities whose `mcActivityID` the daemon reports as ended.
- `PushRegistrar` calls `registerForRemoteNotifications()` on every launch; success posts the token with its environment (development build → sandbox, TestFlight → production) and sets `apns_registered`; the free-team failure (`no valid aps-environment entitlement`, OBSERVED) is expected and simply leaves `apns_registered=false` — it is not an error state. · CHANGED (rev 3)

### 16.6 Background behaviour

- SSE runs only while `scenePhase == .active`. On `.active`: refresh token if needed, reconnect with `Last-Event-ID`; if backgrounded > 5 min, fetch `/snapshot` first.
- Route `apns` only: remote notifications wake the NSE (not the app); push-to-start and token rotation wake the app briefly. Free team: nothing wakes the app; it only runs in the foreground or in an opportunistic `BGAppRefreshTask`. · CHANGED (rev 3)
- `BGAppRefreshTask` (`vector.refresh`) requests `/snapshot` opportunistically to keep widgets fresh; never relied upon for correctness.
- Notification "Deny" action runs in the app's background launch with ~30 s of time: challenge → device-key signature → POST (E17 measures it).

### 16.7 Visual direction

Plain and dense, native controls. System font, `.monospaced()` for commands and paths. No gradients, illustrations, emoji or custom chrome. Copy is literal ("Permission needed", "Allow once", "Mac not reporting since 14:02").

---

## 17. Repository structure and module boundaries · CHANGED (native iOS: `ios/` replaces `web/`; Go `apns`, `liveactivity`, `auth/devicekey`)

```
vector/
├── cmd/vector/main.go                     subcommand dispatch only
├── internal/
│   ├── hookshim/                      `vector hook`: stdin → frame → socket/spool; PermissionRequest wait
│   ├── ipc/                           socket server, frame codec, peer-UID check, spool writer/replayer
│   ├── claude/
│   │   ├── adapter/claudehooks202610/ raw → normalized; fixtures/*.json
│   │   ├── minimize/                  per-tool input minimisation
│   │   └── settings/                  install/uninstall merge into ~/.claude/settings.json
│   ├── redact/                        secret patterns, applied to all stored strings
│   ├── events/                        envelope types, type registry, severity
│   ├── store/                         sqlite open, migrations (embed), writer goroutine, read pool, repos per table
│   ├── sessions/                      state machine, lineage, liveness (kinfo_proc), wake detection
│   ├── arbiter/                       permission hold/release, decision mapping, correlation
│   ├── presence/                      ioreg HIDIdleTime, marker file
│   ├── gitc/                          git collector, gh PR collector
│   ├── checks/                        config → definitions, runner, passive matcher
│   ├── notify/                        alert rules, dedupe, quiet hours, payload encryption
│   ├── apns/                          JWT signer, HTTP/2 client per environment, response handling
│   ├── liveactivity/                  aggregate state, coalescing, lifecycle (start/update/end/rotate)
│   ├── auth/
│   │   ├── devicekey/                 P-256 public key parsing (X9.63), ECDSA verify, statement parsing
│   │   ├── challenge/                 single-use challenges
│   │   └── tokens/                    access tokens, scopes, rate limits, pairing/rekey codes
│   ├── api/                           router (scope table), handlers, SSE broker
│   ├── health/                        aggregation for /health and doctor
│   ├── config/                        config.toml schema + validation
│   ├── audit/                         audit writer, export, verify
│   └── platform/darwin/               launchd plist, keychain, tailscale CLI wrapper
├── ios/
│   ├── Vector.xcodeproj
│   ├── Vector/                app target: App, Screens/, Components/, Coordinators/
│   ├── VectorWidgets/         Live Activity + widgets
│   ├── VectorNotificationService/
│   ├── Packages/VectorKit/                Sources/VectorKit/{API,SSE,Models,Crypto,Snapshot,Activity}/, Tests/
│   ├── VectorTests/           unit + snapshot tests
│   └── VectorUITests/         XCUITest flows against a stub daemon
├── test/
│   ├── fixtures/hooks/                recorded real hook payloads (from E-tests), redacted
│   ├── fixtures/statements/           signed statements from a real Secure Enclave key (E11) for Go verify tests
│   ├── fakeclaude/                    replays fixture sequences through `vector hook` like Claude would
│   ├── fakeapns/                      HTTP/2 TLS server that validates headers, JWT and payload shape
│   ├── stubdaemon/                    daemon in test mode with seeded data for XCUITest
│   └── e2e/                           daemon + fakeclaude + iOS Simulator UI tests
├── deploy/
│   ├── launchd/dev.vector.daemon.plist.tmpl
│   └── tailscale/acl-snippet.hujson
├── docs/ (see §23)
├── Makefile
├── go.mod
└── LICENSE (MIT, yours)
```

Dependency rule (enforced by an import test): `hookshim` imports only `ipc` frame types + stdlib. `api` never imports `store` write methods directly — it calls `arbiter`, `checks`, `auth`, `notify` services. Only `store/writer` opens a write connection. `apns` knows nothing about events; `notify` and `liveactivity` hand it fully formed requests. On iOS, extensions depend only on `VectorKit`, never on the app target.

Key internal interfaces (Go):

```go
type Ingestor interface { Ingest(ctx context.Context, f ipc.Frame) error }
type Adapter interface  { Name() string; Normalize(raw json.RawMessage, meta ipc.Meta) ([]events.Event, []events.Warning) }
type Arbiter interface {
    Request(ctx context.Context, req PermissionInput) (hookOutput json.RawMessage /*nil=no decision*/, err error) // blocks up to hold
    Decide(ctx context.Context, id string, d VerifiedDecision, actor Actor) (Result, error)                   // CAS; d already signature-checked
    OnNativeAnswered(sessionID, toolName, inputHash string) /* PostToolUse/Failure, §7.2 c */; OnShimClosed(requestID string) /* §7.2 e */; OnPresence(active bool); OnSessionGone(sessionID string)
}
type Verifier interface { // auth/devicekey
    VerifyStatement(ctx context.Context, raw []byte, sigDER []byte, purpose Purpose) (Statement, DeviceKey, error)
}
type Presence interface { Active() bool; Subscribe() <-chan bool }
type GitCollector interface { Refresh(ctx context.Context, repoID string, reason string) }
type CheckRunner interface { Run(ctx context.Context, checkID string, trigger Trigger) (RunID, error); Cancel(runID string) error }
type Notifier interface { Emit(ctx context.Context, n Notification) }
type APNs interface { Send(ctx context.Context, req apns.Request) (apns.Response, error) }
type LiveActivities interface { OnStateChange(s Aggregate); OnPresence(active bool); OnCapabilities(deviceID string, c Capabilities) }
type Broker interface   { Publish(e events.Event); Subscribe(since int64) (<-chan events.Event, func()) }
```

Key interfaces (Swift, `VectorKit`):

```swift
protocol APIClient: Sendable { func snapshot() async throws -> Snapshot; func permission(_ id: String) async throws -> PermissionWithChallenge
                               func decide(_ id: String, statement: Data, signature: Data, note: String?) async throws -> DecisionResult }
protocol EventStream: Sendable { func events(since: Int64?) -> AsyncThrowingStream<StreamItem, Error> }
protocol Signer: Sendable { func deviceSign(_ data: Data) throws -> Data
                            func approvalSign(_ data: Data, reason: String) async throws -> Data }
protocol SnapshotStore: Sendable { func read() -> WidgetSnapshot?; func write(_ s: WidgetSnapshot) throws }
```

---

## 18. Configuration, environment, launchd, Tailscale, APNs · CHANGED (native iOS: `[apns]`, `[live_activity]`, install steps)

### 18.1 `config.toml`

```toml
owner_login = "you@example.com"        # must match Tailscale-User-Login
listen = "127.0.0.1:7317"              # validated: loopback only
public_host = "mbp.tail1234.ts.net"
mac_label = "MacBook"                  # shown in the Live Activity

[approval]
hold_seconds = 60                      # [E1]
hold_seconds_max = 120
presence_idle_seconds = 90
presence_marker = "~/.vector-present"
never_remote = ["Bash(git push *)", "Bash(sudo *)"]

# [apns] is optional: present only after paid enrolment (route `apns`). Absent on the free Personal Team; `vector doctor` then reports "APNs: not configured (free team)", which is a normal state. · CHANGED (rev 3)
[apns]
team_id = "ABCDE12345"
bundle_id = "dev.yourname.vector"
production_key_id = "KEY1234567"       # .p8 itself lives in the Keychain (vector apns import)
sandbox_key_id = "KEY7654321"

[notifications]
turn_completed_min_seconds = 120
quiet_hours = "00:30-07:30"
quiet_hours_allow_permissions = true
lock_screen_redact = false

[live_activity]
enabled = true
min_update_interval_seconds = 30
heartbeat_seconds = 300
stale_after_seconds = 360
end_after_idle_seconds = 600
end_after_presence_seconds = 300

[privacy]
prompt_preview_chars = 0               # 0 = off
turn_preview_chars = 200
live_activity_labels = "name"          # name | alias | none
retention_events_days = 30

[[project]]                            # see §12.2; optional `alias = "Project A"` for live_activity_labels = "alias"
```

### 18.2 Environment variables (all optional; config wins unless noted)

| Var | Purpose |
|---|---|
| `VECTOR_HOME` | Data dir (default `~/Library/Application Support/Vector`) |
| `VECTOR_CONFIG` | Config path |
| `VECTOR_SOCKET` | Socket path (shim and daemon). **Must be ≤ 100 bytes: macOS rejects longer Unix socket paths with `bind: invalid argument` (OBSERVED).** `vector doctor` checks the resolved path length; the default `~/Library/Application Support/Vector/vector.sock` is fine for normal home directories, and a long `VECTOR_HOME` falls back to `$TMPDIR`-style short paths. · CHANGED (rev 3) |
| `VECTOR_LOG_LEVEL` | debug/info/warn |
| `VECTOR_DEBUG` | Shim writes diagnostics to `$VECTOR_HOME/logs/shim.log` |
| `VECTOR_DEV_INSECURE_LOCAL=1` | Dev only: skip the Tailscale header check on loopback (for the iOS Simulator against a local daemon); refuses to start if `listen` isn't loopback or if built with `-tags release` |
| `VECTOR_APNS_FAKE_URL` | Tests only: send APNs requests to `test/fakeapns`; refused in release builds |

### 18.3 launchd

`~/Library/LaunchAgents/dev.vector.daemon.plist`:

```xml
<plist version="1.0"><dict>
  <key>Label</key><string>dev.vector.daemon</string>
  <key>ProgramArguments</key><array><string>/usr/local/bin/vector</string><string>daemon</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>ThrottleInterval</key><integer>5</integer>
  <key>ProcessType</key><string>Background</string>
  <key>StandardOutPath</key><string>/Users/USER/Library/Logs/Vector/daemon.out.log</string>
  <key>StandardErrorPath</key><string>/Users/USER/Library/Logs/Vector/daemon.err.log</string>
  <key>EnvironmentVariables</key><dict><key>PATH</key><string>/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin</string></dict>
</dict></plist>
```

Load with `launchctl bootstrap gui/$(id -u) <plist>`; restart `launchctl kickstart -k gui/$(id -u)/dev.vector.daemon`. Logs rotate at 10 MiB × 5 (daemon-managed, slog JSON). As a LaunchAgent in the GUI domain the daemon can read the login Keychain items it created.

### 18.4 Tailscale

```
tailscale serve --bg --https=443 http://127.0.0.1:7317
tailscale serve status          # must show only this mapping
tailscale funnel status         # must show nothing
```
MagicDNS and HTTPS certificates must be enabled in the tailnet admin. Enabling HTTPS publishes the machine's `*.ts.net` name in Certificate Transparency logs (a name, not access). ACL snippet (`deploy/tailscale/acl-snippet.hujson`) restricts `tcp:443` on the Mac to the owner's user. The iPhone runs the Tailscale iOS app; App Transport Security is satisfied by the valid certificate with no exceptions.

**Control plane (rev 3): the standard Tailscale control plane (`controlplane.tailscale.com`) is required.** The Mac was previously joined to a self-hosted Headscale server; it is switched with `tailscale up --login-server=https://controlplane.tailscale.com --reset` and `vector doctor` fails if `tailscale debug prefs` reports any other `ControlURL`, because `ts.net` HTTPS certificates are issued through Tailscale's own control plane. OBSERVED on the standard plane (Phase 0): `CertDomains` lists the Mac's `ts.net` name; the first HTTPS request after `tailscale serve` is slow while the certificate is issued (tens of seconds), later requests ~25 ms from the Mac and 200–600 ms from the iPhone over the tailnet; the TLS certificate validates under default App Transport Security with no exceptions. `tailscale serve` supplies `Tailscale-User-Login`, `Tailscale-User-Name`, `X-Forwarded-For`, `X-Forwarded-Proto` and `X-Forwarded-Host`; the daemon's owner check on `Tailscale-User-Login` (§11.2) was exercised: 200 with the owner's header, 403 on loopback without it (OBSERVED). `lsof` shows the listener on `127.0.0.1:7317` only, and Funnel is off. · CHANGED (rev 3)

### 18.5 Install process

Apple side (once, free Personal Team):
1. Sign in to Xcode with the Apple ID (Personal Team). No paid enrolment.
2. Xcode automatic signing registers the App IDs (app, widget extension) and the App Group `group.<bundle prefix>.vector`; Push Notifications and Time Sensitive are not requested. Trust the developer profile once on the phone (Settings → General → VPN & Device Management).
3. Weekly: the free profile expires after 7 days; `make ios-dev` re-signs and reinstalls. (Paid enrolment later: add Push Notifications, Time Sensitive Notifications and the NSE, create APNs keys, `vector apns import`; no other change.) · CHANGED (rev 3)

Mac:
```
make release                         # universal vector binary
sudo install -m 0755 dist/vector /usr/local/bin/vector
vector install                           # data dir, config template, hooks merge (+backup), launchd plist, bootstrap
vector apns import --env production AuthKey_KEY1234567.p8   # into Keychain; file then deleted
vector apns import --env sandbox    AuthKey_KEY7654321.p8
vector doctor                            # all green required (includes an APNs JWT self-test against Apple)
tailscale serve --bg --https=443 http://127.0.0.1:7317
```

iPhone:
```
make ios-testflight                  # paid enrolment only: archive + upload (production APNs)
make ios-dev                         # build & run on the connected iPhone from Xcode (sandbox APNs)
# open app → allow notifications → allow Live Activities (Time Sensitive and APNs need paid enrolment and are skipped)
vector pair --name "iPhone 12"           # on the Mac: QR + code (5 min)
# app: scan → Face ID once to create and prove the approval key → paired
```

`vector uninstall` reverses: unloads launchd, removes hook entries, leaves data and Keychain items unless `--purge`.

---

## 19. Implementation plan (complete product, ordered to avoid rework) · CHANGED (native iOS: phases 6, 12, 14, 15, 15b, 16, 18)

Every phase ends with its tests green. Nothing is stubbed "for V2"; phases are build order, not releases.

| # | Subsystem | Depends on | Deliverables | Tests | Failure cases covered |
|---|---|---|---|---|---|
| 0 | **Verification spike (throwaway)** | — | A logging-only `vector hook` that dumps raw frames to a file; run E1–E8 on the real Mac; save redacted fixtures. A throwaway iOS target that creates Secure Enclave keys and dumps signed statements (E11 fixtures), and starts a Live Activity via push-to-start from `curl` (E15) | — | Produces fixtures + parameter values; **does not change architecture** |
| 1 | Repo, CI, contracts | — | Makefile, go.mod, lint, `go-licenses`, `govulncheck`; `events` types; `ipc` frame codec; `docs/api.md`; DB migration 0001; `VectorKit` model types generated from the same JSON schemas | codec round-trip, migration up on empty DB, Go↔Swift model schema conformance test | — |
| 2 | Store | 1 | writer goroutine, read pool, table repos, retention pruner | concurrency (1 writer, N readers), WAL checkpoint, disk-full simulation | DB unavailable → degraded flag |
| 3 | IPC + shim + spool | 1 | socket server with peer-UID check, shim, spool replay | fuzz shim; daemon-down; slow socket; 1 MiB+ input | daemon crash, schema garbage |
| 4 | Adapter + minimise + redact | 1, fixtures | `claudehooks202610`, minimisation table, redaction corpus | golden tests per fixture; unknown fields; missing fields | schema change |
| 5 | Sessions | 2, 4 | state machine, lineage, liveness, wake detection, restart recovery, transcript-stat backfill | table-driven transitions; PID reuse; clear/resume/fork sequences; contended | Claude crash, Mac sleep, daemon restart |
| 6 † | Auth | 2 | pairing/rekey codes, challenges, device-key verification (X9.63 keys, DER signatures), statement parser, access tokens, scopes table, rate limits | full matrix in §11.3 using E11 fixtures from a real Secure Enclave and software P-256 keys | stolen phone, replay, clock skew, revoked key |
| 7 | API + SSE broker | 2, 5, 6 | read routes, snapshot, audit read, SSE with resume/reset, bearer auth | resume across gaps, reset path, 4-stream cap, token expiry mid-stream | SSE drop |
| 8 | Presence | — | ioreg poller, marker file | parser tests on captured ioreg output | — |
| 9 | Arbiter | 3, 5, 6, 7, 8 | hold/release, signed decision path, decision mapping, CAS, idempotency, correlation, release triggers | every row of §7.2/§7.3.1/§7.4; fake clock; concurrent decide; native_answered race; shim disconnect | timeouts, multiple requests, phone offline |
| 10 | Git + gh | 2, 5 | collectors, debounce, repo discovery | temp repos with merge/rebase/conflict; locked index; `gh` missing | git lock contention |
| 11 | Checks | 2, config | runner, queue, cancel, passive matcher | timeout kills group; output tail redaction; remote_trigger=false enforced | runaway process |
| 12 † | APNs + notifications + Live Activity (daemon) | 2, 6 | `apns` (JWT, HTTP/2, per-environment pools, error handling), `notify` (rules, dedupe, quiet hours, payload encryption), `liveactivity` (aggregate, coalescing, start/update/end/rotate, stale heartbeat) | `fakeapns`: headers, JWT refresh cadence, 400/403/410/413/429/5xx paths; payload plaintext check; Live Activity schema and ≤ 4 KB test; lifecycle with fake clock incl. 7h45m rotation | APNs key rejected, token invalid, throttling; free team: built and tested against `fakeapns` only, dormant until a device reports route `apns` |
| 13 | Health + doctor + install/uninstall | all daemon | `/health`, `vector doctor` (incl. APNs self-test), `vector apns import`, settings merge with backup, launchd, keychain | settings merge idempotence; uninstall leaves foreign hooks intact | hooks removed |
| 14 † | iOS foundation (`VectorKit` + app shell) | 7, 6 | API client, SSE client, `AppStore`, `SessionAuth`, `Signer` (Secure Enclave), pairing + rekey flows, push registration, snapshot store, deep link router, tab shell | Swift Testing: SSE parser, store reducers, seq idempotence, statement bytes match Go parser, push-payload decrypt against Go-encrypted vectors | reconnect, token expiry |
| 15 † | iOS screens | 14 | all §16.4 screens, permission decision flow with Face ID, notification categories and background Deny, audit, settings | XCUITest against `stubdaemon` on iPhone 12 simulator profile; accessibility audit (`performAccessibilityAudit`) | offline decision retry, biometry unavailable |
| 15b † | iOS extensions | 12, 14 | Notification Service Extension; widget extension with Live Activity (all presentations) and widgets; `LiveActivityCoordinator` | NSE decrypt/timeout tests; widget snapshot tests; Live Activity previews; push-to-start in Simulator via `fakeapns`-generated payloads | NSE failure → placeholder; free team: the NSE builds and is exercised only against synthetic payloads; widget extension and local Live Activity run on device |
| 16 † | E2E integration | all | fakeclaude scenarios through real daemon + iOS Simulator (Simulator supports ActivityKit push testing on Apple-silicon Macs, VERIFIED) | §20.1 scenario list | — |
| 17 | Hardening | all | security checklist, fuzzing, soak (72 h with fakeclaude at realistic rates), perf budgets | §11.3, soak | leaks, unbounded tables |
| 18 † | Real-device validation | all | §20.2 executed on the real Mac + iPhone 12 and recorded as OBSERVED in `docs/verification.md` | — | —; free team: E9, E15, E16 and the remote half of E17 are recorded as BLOCKED (free-tier limitation), not OBSERVED |

Performance budgets (checked in 17): shim wall time p99 < 15 ms for async events on an M-series Mac; ingest-to-SSE p95 < 150 ms; hook-to-APNs-request p95 < 300 ms; daemon RSS < 60 MB with 10 live sessions; DB < 200 MB at 30-day retention under heavy use; app cold start to cached Sessions screen < 1 s on iPhone 12; NSE decrypt < 200 ms.

---

## 20. Testing strategy · CHANGED (native iOS: Swift test layers; E9–E11 replaced; E15–E17 added)

### 20.1 Automated

- **Unit (Go)**: adapters (golden fixtures), minimise/redact, state machine, arbiter (fake clock), scope table, settings merge, git parsers, notification rules, statement verification (real SE fixtures + software keys, DER edge cases, high-S signatures accepted per ECDSA), APNs JWT and request building, Live Activity aggregation and payload size, store repos.
- **Unit (Swift)**: SSE parser (chunk boundaries, `retry`, comments, reconnect), `AppStore` reducers, statement builder byte-exactness against Go, push payload decrypt (Go-produced vectors), snapshot store, deep-link router. Signer tested with a software P-256 key behind the `Signer` protocol; the Secure Enclave path is covered on device (E11).
- **Integration**: daemon in-process with temp DB and temp socket; `fakeclaude` sequences: single session happy path; 5 concurrent sessions; clear/resume/fork lineage; RC bridge id present; subagent nesting; StopFailure; schema drift (renamed field, new event).
- **Permission-flow**: hold → signed allow; hold → signed deny+interrupt; allow signed with device key (rejected); hold → timeout; presence active → hold 0; no APNs registration → hold 0; notifications unauthorised → hold 0; native_answered during hold; two concurrent requests same session; decision after expiry (409); expired challenge (410); input_hash mismatch (422); duplicate POST same key; daemon killed mid-hold (shim prints nothing); malformed suggestions (allow_session_rule hidden).
- **Push**: `fakeapns` asserts topic, push type, priority, collapse ID, JWT age, and that no alert payload contains plaintext beyond the placeholder; Live Activity start/update/end/rotate sequences; 410 invalidation; 429 backoff.
- **Multi-session**: 10 sessions × 200 events/min for 10 min; ordering per session preserved; no cross-session leakage in snapshot; Live Activity coalescing holds ≤ 1 update / 30 s.
- **Network-loss**: SSE client killed for 30 s / 2 h (forces `reset`); APNs unreachable then recovered.
- **Mac restart**: kill -9 daemon with spool backlog of 10k frames; launchd bootstrap restores; pending → released(daemon_restart); Live Activity resumes updates.
- **Claude restart**: process exit without SessionEnd → lost within 10 s; resume in new terminal → process_changed.
- **iOS UI (XCUITest)**: pair against `stubdaemon`; Sessions → detail; Inbox decision with Face ID simulated (Simulator Features → Face ID → Matching / Non-matching); background → foreground resume; token expiry during stream; deep links from notification and widget; Dynamic Type XXXL layout; VoiceOver labels.
- **Security**: §11.3 as automated tests; shim fuzzing; route-scope exhaustiveness test; statement parser fuzzing.
- **E2E**: daemon + fakeclaude + iOS Simulator app: pair, see sessions, receive a permission push (Simulator push via `fakeapns`-generated `.apns` file), approve with simulated Face ID, observe the hook output in fakeclaude.

### 20.2 Real-device validation (actual Mac, Claude Code, iPhone 12 on iOS 27, Tailscale)

Each experiment records result, Claude Code version, iOS version and date in `docs/verification.md`, turning UNKNOWN into OBSERVED.

| # | Experiment | Procedure | Pass / outcome recorded | Parameter it sets |
|---|---|---|---|---|
| E1 | Native dialog during sync hold | Spike shim that sleeps 30 s on PermissionRequest. Start `claude --remote-control`, trigger `npm install x`. Watch terminal and Claude app | Record whether the dialog/RC prompt appears before the hook returns; whether `Notification(permission_prompt)` fires during or after | `hold_seconds` default; whether native_shown trigger is primary |
| E2 | Late decision after native answer | If E1 shows concurrency: answer in terminal at 5 s, shim returns allow at 30 s | Record which wins; confirm Vector release-on-native prevents it | none (guard already designed) |
| E3 | Shim parent PID | Exec-form hook prints `getppid()` and `ps -o comm= -p` | parent is the claude process (for CLI, VS Code, Desktop, RC server) | liveness strategy per host |
| E4 | Outcome correlation | Approve via hook, check PostToolUse arrives with matching tool_input | match rate over 50 approvals | correlation window |
| E5 | Mode staleness | Shift+Tab without other activity; measure time until next event carries new mode | typical lag | UI copy only |
| E6 | Subagent completeness | Run tasks spawning nested/background subagents in CLI, VS Code, Desktop | Start/Stop pairing rate | `partial` heuristics |
| E7 | RC deep link | Compare `$CLAUDE_CODE_BRIDGE_SESSION_ID` to the URL in the Claude app; tap "Open in Claude" from Vector on the iPhone | IDs equal? Universal link opens the Claude app at the session? | deep-link form |
| E8 | Bash failure semantics | `false`, `exit 3`, a failing `npm test` | PostToolUse vs PostToolUseFailure | passive check labelling |
| E9 † | APNs alerts on iPhone 12 / iOS 27 | 50 permission alerts: unlocked, locked, Focus (allowing Time Sensitive / not), Low Power Mode; collapse-ID replacement on resolve | delivery latency p50/p95; NSE decrypt success rate; replacement works | `hold_seconds` lower bound; alert copy. **Phase 0 status: BLOCKED on the free team (no push entitlement).** |
| E10 † | App background & resume | Background 1 min / 30 min / overnight; reopen; also BG refresh effect on widget freshness | time to live data; snapshot path taken; widget age distribution | snapshot threshold; widget staleness copy. **Phase 0 status: PARTIAL (BGAppRefresh scheduled, firing unobserved); finish in phase 18.** |
| E11 † | Secure Enclave keys and Face ID | Create both keys; sign 100 statements; verify in Go; add an alternate appearance in Face ID settings and confirm the approval key becomes unusable while the device key keeps working; reboot; iOS update | all signatures verify; biometry change invalidates approval key only; keys survive reboot and update | re-key UX copy. **Phase 0 status: DONE except biometry-change, reboot and iOS-update persistence (relaunch persistence and 103/103 Go verification OBSERVED).** |
| E12 | Mac sleep with caffeinate | Lid closed on AC vs battery; sleep/wake cycles | wake detection fires; RC reconnects; Vector recovers; Live Activity goes stale then recovers | — |
| E13 | Presence routing | At desk: permission prompt appears instantly in terminal. Away (idle > 90 s): phone alert first | both | `presence_idle_seconds` |
| E14 | End-to-end soak | One working day of real use with 3+ sessions | no lost events (compare counts vs debug shim log), no fail-open, Live Activity rotation observed if > 7h45m | — |
| E15 † | Live Activity push-to-start, updates, stale, end | From the daemon: push-to-start while away; updates at priority 5 and 10; stop the daemon to force staleness; end with dismissal date; dismiss manually | start succeeds and token arrives; Lock Screen renders on iPhone 12; stale view appears after `stale-date`; dismissal reported | `stale_after_seconds`, `heartbeat_seconds`. **Phase 0 status: BLOCKED for remote start/update; local start/update/render OBSERVED.** |
| E16 † | Live Activity budget | Burst priority-10 updates; then sustained priority-5 every 30 s for 2 h; toggle "More Frequent Updates" in Settings | throttling onset; whether priority 5 is ever delayed noticeably | `min_update_interval_seconds`. **Phase 0 status: BLOCKED (no remote updates).** |
| E17 † | Lock-screen Deny | Phone locked; alert arrives; Deny from the notification after unlocking with Face ID | round trip completes within hold; measure time; failure fallback notification works | whether Deny action stays enabled by default. **Phase 0 status: PARTIAL: local-notification Deny signed in ~25 ms in the background (OBSERVED); network leg tested in the tailnet pass (docs/verification.md); remote delivery BLOCKED.** |

---

## 21. Licensing and platform terms · CHANGED (native iOS)

| Component | Owner | Licence (source) | Reuse decision | Modify | Private use | Redistribute | Attribution | Restrictions / notes |
|---|---|---|---|---|---|---|---|---|
| Claude Code CLI | Anthropic | Proprietary; repo `anthropics/claude-code` ships a LICENSE.md (not re-read in this pass — INFERRED proprietary, use per Anthropic terms) | Use as installed; integrate only via documented hooks/env | No | Per your plan's terms | No | — | Don't bundle or patch it |
| Agentfy plugin | ibrillantes | **MIT** (VERIFIED: repo LICENSE + README) | Not used; idea of local minimisation noted, no code copied | Allowed | Allowed | Allowed | Required if copied | Sends to `webhook.getagentfy.com`; we don't want that dependency |
| Agentfy iOS app | Agentfy | Proprietary App Store app (INFERRED: no source published) | Not used; no UI or code copied | No | Via App Store terms | No | — | — |
| Agentfy backend | Agentfy | Proprietary hosted service (INFERRED) | Not used | — | — | — | — | — |
| onikan27/claude-code-monitor | onikan27 | **MIT** (VERIFIED: repo LICENSE, README) | Reference only (no code reused) | Allowed | Allowed | Allowed | Required if copied | Its keystroke/screen-capture features conflict with this spec's no-shell rule |
| hoangsonww/Claude-Code-Agent-Monitor | hoangsonww | **MIT** (VERIFIED: repo LICENSE badge/README); repo also has a CLA for contributors | Reference only | Allowed | Allowed | Allowed | Required if copied | — |
| shobhit99/claude-watch | shobhit99 | UNKNOWN (not inspected) | Reference for the same blocking-hook pattern only | — | — | — | — | Don't copy without checking licence |
| Apple SDKs (SwiftUI, ActivityKit, WidgetKit, CryptoKit, LocalAuthentication, UserNotifications) and APNs | Apple | Apple Developer Program License Agreement (INFERRED: governs SDK use, APNs access and TestFlight; read it at enrolment) | Use | Your code only | Yes | Only via Apple distribution channels (TestFlight / development provisioning) | — | Paid annual membership; APNs keys are tied to the team; TestFlight builds expire; **free Personal Team is the baseline: no membership fee, 7-day profiles, no APNs/Time Sensitive/remote ActivityKit/NSE execution (OBSERVED). Paid membership is optional and additive** |
| Tailscale | Tailscale Inc. | Client core BSD-3-Clause; service under Tailscale terms (INFERRED from prior knowledge; check before relying) | Use (Personal plan), Mac and iOS apps | — | Yes | — | — | Coordination server sees device metadata, not traffic |
| modernc.org/sqlite, oklog/ulid, BurntSushi/toml | various | BSD-3 / Apache-2.0 / MIT expected | Use | Yes | Yes | Yes | Keep NOTICE | Enforced by `go-licenses` in CI against an allowlist; any non-allowlisted licence fails the build. iOS app has no third-party dependencies. |

Removed since revision 1: `go-webauthn/webauthn`, `SherClockHolmes/webpush-go`, Preact, Vite.

Your own project: MIT (or keep private; nothing above forces either).

---

## 22. THIS IS WHAT WE ARE BUILDING · CHANGED (native iOS)

**Scope.** A single-user, self-hosted Vector for Claude Code on one Mac: all-sessions dashboard, session detail, global activity feed, permission inbox with remote Allow/Deny, Git and PR/CI state, configured checks with phone-triggered runs, APNs alerts, a Lock Screen Live Activity and widgets, connection health, device and key management, and a signed, verifiable audit log. Conversation, prompting and general mode changes stay in Claude Code Remote Control, which Vector links into.

**Architecture.** One Go binary `vector` acting as hook shim, daemon (launchd LaunchAgent) and admin CLI. Claude Code command hooks (exec form; only PermissionRequest synchronous) → Unix socket (0600, same-UID) → daemon → SQLite (WAL) → REST + SSE on 127.0.0.1:7317 → `tailscale serve` HTTPS on the tailnet → native SwiftUI iPhone app. The daemon also sends APNs alerts and ActivityKit pushes directly to Apple.

**Stack.** Go, SQLite (`modernc.org/sqlite`), SSE + HTTPS POST, Swift 6 / SwiftUI / ActivityKit / WidgetKit / CryptoKit Secure Enclave / LocalAuthentication / UserNotifications, APNs (token auth), Tailscale, launchd.

**Security model.** Loopback-only listener; tailnet-only exposure with Funnel forbidden; owner check on `Tailscale-User-Login`; two non-exportable Secure Enclave keys per phone; 15-minute bearer tokens minted by device-key signatures over single-use challenges; every Allow and admin change signed by a Face-ID-gated approval key over a statement binding the exact request, verified by the server; Deny signed by the device key; read-only stream structurally separated from a single decision endpoint; no shell, no prompt sending, no rule persistence beyond the session, no mode switch except to Accept Edits inside an Allow; end-to-end encrypted alert content; minimal Live Activity content; full audit with stored signatures.

**Mobile strategy.** Native SwiftUI app only, built for iPhone 12 on iOS 27 (deployment target iOS 18), with a widget extension (and a Notification Service Extension that activates only on paid enrolment); distributed privately as an Xcode build signed by the free Apple Personal Team (reinstalled every ≤ 7 days). A web client may be added later against the same API and is not part of this build. · CHANGED (rev 3)

**Claude Code integration.** Documented hooks and `$CLAUDE_CODE_BRIDGE_SESSION_ID` only. No transcript content, no control protocol, no PTY, no AppleScript.

**Session architecture.** Sessions keyed by Claude `session_id`, bound to `(pid, start time)` from the hook's parent process, derived status state machine, PID liveness every 10 s, lineage across clear/resume/fork, spool replay and transcript-stat backfill after daemon restart.

**Permission architecture.** Hold-and-release: when you're away from the Mac and your phone can be alerted, Vector holds the PermissionRequest for up to 60 s (tunable by E1/E9) waiting for a signed decision from the phone; at your desk, or on timeout, native dialog, or any failure, it returns no decision and the normal terminal/Remote Control prompt takes over. Decisions are signature-verified, compare-and-set, idempotent, audited, and mapped exactly to the documented hook output.

**Networking.** Tailscale with MagicDNS + HTTPS certs; `tailscale serve` → 127.0.0.1:7317; no public endpoints; one outbound path to APNs.

**Notifications.** Capability-driven (§0.1). Route `apns` (paid enrolment): APNs alerts with encrypted content and remote Live Activity updates. Route `foreground` (free team, baseline): local notifications and a local Live Activity driven by the stream while the app is open, widgets from an App Group snapshot. Closed app on the free team: Claude Code Remote Control's own push. The Live Activity stale state signals that the Mac, or the app, has stopped reporting. · CHANGED (rev 3)

**Persistence.** SQLite with the schema in §8; minimised and secret-redacted event data; no transcripts; 30-day events, 72-hour raw frames, permanent audit, permission and device-key records. On the phone: only the last snapshot in the App Group container and Keychain-held key blobs.

---

## 23. Documentation structure · CHANGED (native iOS: `ios.md`, `push.md`, `setup.md` contents)

```
docs/
  README.md            what it is, what it isn't, install overview
  setup.md             Apple Developer setup, Mac install, APNs key import, Tailscale, iPhone install, pairing, RC push settings
  architecture.md      §4–§7 condensed, diagrams
  api.md               REST + SSE + socket protocol (source of truth for the app)
  events.md            vector.event/1 envelope and type registry
  security.md          threat model, controls, key model, checklist
  permissions.md       hold-and-release behaviour, signed decision protocol, what each button sends
  push.md              APNs alerts, payload encryption, Live Activity lifecycle and content rules, widgets
  ios.md               targets, entitlements, build/distribution, test setup, Simulator push testing
  operations.md        doctor, logs, backups (sqlite .backup), uninstall, lockdown, re-key, APNs key rotation
  verification.md      E1–E17 results (OBSERVED), Claude Code and iOS versions tested
  adapters.md          how to add a hook-schema adapter
  decisions/           ADR-0001 … one per row of the reconciliation table (ADR for native iOS supersedes the PWA ADR)
```

### Development commands

```
make dev             # daemon with VECTOR_DEV_INSECURE_LOCAL=1 for the iOS Simulator
make test            # go test ./... + swift test (VectorKit) + xcodebuild test (app)
make e2e             # daemon + fakeclaude + fakeapns + iOS Simulator UI tests
make fuzz            # shim, adapter and statement-parser fuzzers (60 s each)
make lint            # golangci-lint, swiftformat --lint, swiftlint
make licenses        # go-licenses allowlist
make release         # universal vector binary, -tags release
make ios-dev         # build and install on the connected iPhone (sandbox APNs)
make ios-testflight  # archive and upload to TestFlight (production APNs)
```

---

## 24. Sources

- Claude Code — Hooks reference: https://code.claude.com/docs/en/hooks
- Claude Code — Automate actions with hooks (guide): https://code.claude.com/docs/en/hooks-guide
- Claude Code — Choose a permission mode: https://code.claude.com/docs/en/permission-modes
- Claude Code — Remote Control: https://code.claude.com/docs/en/remote-control
- Claude Code — Agent SDK hooks: https://code.claude.com/docs/en/agent-sdk/hooks
- Issue #49525 (setMode bypassPermissions dropped): https://github.com/anthropics/claude-code/issues/49525
- Issue #97656 (ExitPlanMode allow regression): https://github.com/anthropics/claude-code/issues/97656
- Docs-change mirror showing PermissionRequest input lacks tool_use_id: https://github.com/gabriel-dehan/claude_hooks/issues/64
- Apple — Displaying live data with Live Activities: https://developer.apple.com/documentation/activitykit/displaying-live-data-with-live-activities
- Apple — Starting and updating Live Activities with ActivityKit push notifications: https://developer.apple.com/documentation/activitykit/starting-and-updating-live-activities-with-activitykit-push-notifications
- Apple — Establishing a token-based connection to APNs: https://developer.apple.com/documentation/usernotifications/establishing-a-token-based-connection-to-apns
- Apple — Modifying content in newly delivered notifications: https://developer.apple.com/documentation/usernotifications/modifying-content-in-newly-delivered-notifications
- Apple — CryptoKit `SecureEnclave.P256.Signing.PrivateKey`: https://developer.apple.com/documentation/cryptokit/secureenclave/p256/signing/privatekey
- onikan27/claude-code-monitor: https://github.com/onikan27/claude-code-monitor
- hoangsonww/Claude-Code-Agent-Monitor: https://github.com/hoangsonww/Claude-Code-Agent-Monitor
- Agentfy plugin: https://github.com/ibrillantes/claude-code-plugin
- claude-watch (same blocking-hook pattern, licence not checked): https://github.com/shobhit99/claude-watch
