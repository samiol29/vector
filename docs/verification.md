# Vector — Phase 0 verification results

Date: 2026-10-05 · Claude Code 2.1.289 (claude.ai login, Pro) · macOS 27.0.1 (26A434) · Go 1.27.1 · Xcode 27.0 (27A266a) · Git 2.56.0 · gh 2.102.0 · Tailscale 1.102.4 (stopped)

Method: a logging-only Go hook shim (`spike/phase0/hookdump`) registered through `claude --settings <file>` (exec form, `command` + `args`, all 15 events) on throwaway `claude` instances in a scratch git repo, driven through a stdlib PTY driver (`spike/phase0/driver`). `~/.claude/settings.json` was never modified. Inherited `CLAUDE*`/`ANTHROPIC_*` variables were scrubbed from the test instances (an inherited `CLAUDE_CODE_CHILD_SESSION` disables transcript saving). Transcript files were never opened. Raw logs stay outside the repo; only redacted fixtures are committed.

Tags: OBSERVED = seen on this Mac; UNKNOWN = not tested or not testable here.

## Results

| ID | Result | Tag |
|---|---|---|
| E0 | Exec form (`command` + `args`) works. `async: true` works. `timeout` is seconds. Parent PID of the shim is the `claude` process. | OBSERVED |
| E1 / U1 | **The native dialog is shown concurrently with the running `PermissionRequest` hook** (visible ≤ ~30 ms after the hook starts; the TUI shows "running PermissionRequest hook"). A hold does not defer the native prompt; it is a race. A hook that returns no output after its hold leaves the dialog in place; nothing is auto-decided. | OBSERVED |
| E1 / Notification | `Notification(permission_prompt)` ("Claude needs your permission") arrives **~6.0 s after** the dialog appears, during the hold. It does not arrive if a hook decision lands first (decision at 5 s: no Notification). | OBSERVED |
| E1 / decisions | Hook `allow` and `deny` each resolve the dialog with no native input. `deny.message` reaches Claude. `deny` + `interrupt:true` aborts the turn (no PostToolUse and **no Stop** afterwards). | OBSERVED |
| E2 / U2 | **Native answer wins; late hook output is ignored.** Native Allow while the hook is still sleeping: the tool runs, the **hook is not killed** (runs to completion, its late `deny` and late `allow+setMode acceptEdits` have no effect; mode stayed `default`). Native Deny/No: the hook receives SIGTERM ~40 ms later. | OBSERVED |
| E3 / U3 | `getppid()` of the shim is `claude` (comm `claude`) for interactive CLI, `-p`, and `--remote-control`. VS Code and Desktop hosts were not tested. | OBSERVED (CLI) / UNKNOWN (VS Code, Desktop) |
| E4 / U4 | 8/8 hook-decided permission requests matched their `PostToolUse` by sha256 of the canonical `tool_input` (small sample, sequential and 3 parallel calls with distinct inputs; 50-approval sample not run). `PermissionRequest` has **no `tool_use_id`** (spec correct; the current public hooks page implies otherwise). `PreToolUse` (with `tool_use_id`) fires 10–25 ms **before** `PermissionRequest` for the same call. | OBSERVED |
| E5 / U5 | Shift+Tab fires no hook. The new mode first appears on the next event (here 26 s later, at `UserPromptSubmit`: `default` → `acceptEdits`). Lag = time to next event. | OBSERVED |
| E6 / U6 | Real subagent: `SubagentStart` and `SubagentStop` paired (CLI). Background agent: parent `Stop` fires before the child's `SubagentStop`; a follow-up `UserPromptSubmit` then fires (system re-prompt). **Every turn also emits an internal `SubagentStop` with `agent_type: ""`, a fresh `agent_id`, no `SubagentStart`, and a `last_assistant_message` (appears to be prompt-suggestion output).** VS Code/Desktop not tested. | OBSERVED (CLI) / UNKNOWN (others) |
| E7 / U7 | `$CLAUDE_CODE_BRIDGE_SESSION_ID` equals the path segment of `https://claude.ai/code/<id>` exactly (`session_…` form). The env var is **absent on `SessionStart` (before RC connects) and on `SessionEnd`**, present on events in between. iPhone universal-link behaviour not tested. | OBSERVED (ID equality) / UNKNOWN (universal link) |
| E8 / U10 | Non-zero Bash exit → `PostToolUseFailure` with `error: "Exit code N"`; zero exit → `PostToolUse`. `false` and `echo`/`touch` in cwd are auto-approved with no `PermissionRequest`. | OBSERVED |
| Mode mapping | `setMode acceptEdits` (destination `session`) took effect immediately (same tool's `PostToolUse` already `acceptEdits`; next `Write` did not prompt). `addRules` with `destination: session` suppressed the prompt for the identical second command. | OBSERVED |
| Lifecycle | `/compact`: `PreCompact(trigger=manual)` then `SessionStart(source=compact)` with the **same** `session_id`, no `SessionEnd`. `/clear`: `SessionEnd(reason=clear)` then `SessionStart(source=clear)` with a **new** `session_id`. `/exit`: `SessionEnd(reason=prompt_input_exit)`. `Notification(idle_prompt)` fires 60.0 s after the last activity. `CwdChanged` carries `old_cwd`/`new_cwd`; the common `cwd` field still holds the old directory. | OBSERVED |
| Presence input | `ioreg -c IOHIDSystem` exposes `HIDIdleTime` in nanoseconds (parseable). | OBSERVED |
| E9–E11, E15–E17 (iOS) | Run in the second pass; see the iOS section below. | see below |
| E12–E14, E16 | Not in Phase 0 scope or need the phone. Tailscale is stopped. | UNKNOWN |
| `StopFailure`, `PermissionDenied` | Could not be induced; no fixtures. | UNKNOWN |

## Fixtures

`spike/phase0/fixtures/claude-2.1.289/` holds 18 redacted hook-stdin objects plus `MANIFEST.json` (key sets). Redaction is structural: key sets and types preserved; ids, paths, prompt/assistant text and tool output replaced. Regenerate with `spike/phase0/tools/make_fixtures.py`.

New top-level keys seen that the spec does not list: `prompt_id`, `effort` (object), `scratchpad_dir`, `duration_ms`, `tool_response`, `background_tasks`, `session_crons`, `stop_hook_active`, `agent_transcript_path`, `old_cwd`/`new_cwd`. The adapter will record these as `unknown_fields` unless added to the known set.

## Spec findings (smallest changes; none alter the architecture)

1. **§7.2 / U1 premise.** The native prompt is not deferred. Reword "MC gets first refusal" to "MC gets a head start"; the hold is a race. The spec's pre-decided "shown concurrently" fallback applies, but:
2. **Release trigger (c).** `Notification(permission_prompt)` arrives ~6 s late, so it cannot be the primary "native answered" signal. Native answers are detectable only as: native Deny → shim socket closes (trigger e, already designed); native Allow → shim is **not** killed, so add `PostToolUse`/`PostToolUseFailure` with matching `(session, tool_name, input_hash)` as a release trigger (`released: native_answered`). For a long-running tool this can lag; a phone decision in that window is accepted, signed and audited but ignored by Claude Code (VERIFIED harmless). The audit/UI outcome for a decision must therefore be "delivered", not "applied", until correlated. This softens §7.4's "never let it happen".
3. **§6.2 state machine.** `deny + interrupt` produces no `Stop`. Add: after a decided interrupt, the session returns to `idle` on decision rather than waiting for `Stop`.
4. **§2.2 SubagentStop.** Ignore `SubagentStop` with empty `agent_type` and no matching `SubagentStart` (internal, once per turn); do not store its `last_assistant_message`.
5. **§5.3 / §6.1 bridge id.** Latch `bridge_session_id` from the first frame that has it and clear it on process end, not per frame (absent on SessionStart/SessionEnd).
6. **§6.2 mode.** `SessionStart(source=compact)` keeps the session id; only `clear` rolls a new one. Lineage logic for `compact` must not create a predecessor link.
7. **Hook env.** `CLAUDE_CODE_SESSION_ID`, `CLAUDE_PROJECT_DIR`, `CLAUDE_ENV_FILE` are present in hook env (useful, not required).
8. **Naming.** The spec file was committed as `docs/mission-control-spec (1).md`; it is now `docs/vector-spec.md`. Its body still says "Mission Control"/`mc`/`MissionControl`; renaming those identifiers is deferred to the permanent implementation.

## Parameter values

- `hold_seconds`: leave at 60 (`hold_seconds_max` 120). Native prompt is concurrent, so the hold costs the Mac user nothing; its only cost is a stale-looking phone request after a native answer.
- Notification(permission_prompt) lag: ~6 s. Idle prompt: 60 s.
- Correlation window 120 s: unchanged (observed gaps 0.1–0.2 s for fast tools).
- Hook shim wall time was not benchmarked (the spike shim spawns `ps`); budget check deferred to Phase 17.
- `presence_idle_seconds` 90: unchanged; E13 not run.

---

# Phase 0, second pass: iOS, free Personal Team

Device: iPhone 12 (iPhone13,2), iOS 27, Developer Mode on, paired over USB. Team `7DWM8C64RQ` "Personal Team"; Xcode records `isFreeProvisioningTeam = 1`. Spike app: `spike/phase0/ios` (project generated by `gen_project.py`, built with `xcodebuild -allowProvisioningUpdates`). All results below are OBSERVED on the device unless stated.

## Capability matrix under the FREE Personal Team

| Capability | Result | Evidence |
|---|---|---|
| Push Notifications (`aps-environment`) | **BLOCKED / FREE-TIER-LIMITATION** | xcodebuild: "Personal development teams … do not support the Push Notifications capability". On device without it: `registerForRemoteNotifications` fails: `no valid "aps-environment" entitlement string found for application`. |
| Time Sensitive Notifications | **BLOCKED / FREE-TIER-LIMITATION** | xcodebuild: "… do not support the Time Sensitive Notifications capability". `timeSensitiveSetting = notSupported` on device. |
| APNs auth key (.p8) | **BLOCKED** (needs the paid program; not creatable on a Personal Team — INFERRED from the two rows above; not attempted in the portal) | — |
| ActivityKit remote push (push token, push-to-start) | **BLOCKED** | `Activity.request(pushType: .token)` fails (`SessionCore.PermissionsError` code 3); no push-to-start token is ever delivered. |
| Live Activities, local (`pushType: nil`) | **WORKS** | Started, updated locally, rendered on the Lock Screen by the widget extension ("2 waiting · 0 working · SpikeMac · updated hh:mm"), `areActivitiesEnabled = true`, `frequentPushesEnabled = true`. The stale presentation (`isStale` text) was not confirmed by the user. A local activity can only be updated by the running app. |
| WidgetKit extension | **WORKS** (builds, signs with its own free App ID, installs, hosts the Live Activity UI). Home/Lock widget gallery not visually checked. | — |
| App Groups | **WORKS** | Profile includes `group.dev.mrithul.vspike`; `containerURL(forSecurityApplicationGroupIdentifier:)` non-nil on device, file written. |
| Keychain Sharing | **WORKS (wildcard form)** | Profile carries `keychain-access-groups = 7DWM8C64RQ.*`; add/read in `7DWM8C64RQ.dev.mrithul.vspike.shared` succeeded. |
| Secure Enclave device key | **WORKS** | Created, persisted in Keychain (`AfterFirstUnlockThisDeviceOnly`), reloaded in a later background launch. 100 signatures, p50 13.5 ms, p95 14.1 ms, one 211 ms outlier (first use). |
| Secure Enclave approval key (`.biometryCurrentSet`, `WhenPasscodeSetThisDeviceOnly`) | **WORKS** | Created, reloaded; 3 signatures each required Face ID (1.8–4.0 s including the glance). |
| Go verification of SE signatures | **WORKS** | 103/103 verify in Go (X9.63 public keys, DER ECDSA over SHA-256). **48 of 100 device-key signatures are high-S**, so the verifier must not reject high-S (spec already requires this). `ecdsa.ParseUncompressedPublicKey` needs Go 1.25+ (module here is go 1.25; spec says 1.23+). Fixture: `spike/phase0/fixtures/secure-enclave/se-vectors.json` (public keys and signatures only). |
| Notification Service Extension | **BUILDS, SIGNS, INSTALLS; EXECUTION UNTESTABLE** (an NSE only runs for remote pushes, which are BLOCKED). |
| Local notifications + categories + actions | **WORKS** | `UNNotificationCategory` with `Deny` (`.destructive`, `.authenticationRequired`) and `Review`. Authorization prompt appears; after allow: alert/lock-screen enabled. |
| `.timeSensitive` interruption level on a local notification | Accepted by the API; delivered; true Focus-bypass behaviour not observed (setting reports `notSupported`). | — |
| Background app refresh (BGAppRefreshTask) | **Scheduled OK; not fired within the ~4 minutes observed** (iOS-discretionary). Overnight observation re-armed (app launched with `--run bg,la` at 21:08 IST) and still pending. | UNKNOWN |

Provisioning facts: the free profile **expires after 7 days** (`ExpirationDate 2026-10-12T15:29:55Z`); the app must be reinstalled weekly. Four App IDs were consumed (probe, app, widgets, nse); Apple limits free teams to a small number of new App IDs per week (INFERRED; limit not hit). First launch needs a manual "Trust" of the developer profile on the phone.

## Experiment status

| ID | Status |
|---|---|
| E9 APNs delivery | **BLOCKED** (no push entitlement, no .p8). |
| E10 background behaviour | **PARTIAL**: BG refresh scheduled but unobserved; overnight run pending. App lifecycle hooks via `UIApplicationDelegate` do not fire under the SwiftUI scene lifecycle (use `scenePhase`). |
| E11 Secure Enclave | **DONE except**: biometry-change invalidation (needs the owner to enrol an alternate Face ID appearance; deliberately not done on the owner's phone), reboot persistence, iOS-update persistence. Relaunch persistence OBSERVED. |
| E12 Mac sleep | **Not run** (needs lid-close cycles and the network leg below). |
| E13 presence | HID idle input verified (first pass); end-to-end routing needs the daemon. |
| E14 soak | **Not run** (needs the daemon). |
| E15 push-to-start | **BLOCKED**. Local Live Activity start/update/render: WORKS. |
| E16 push budget | **BLOCKED** (no remote updates). |
| E17 lock-screen Deny | **PARTIAL**: with a local notification, the Deny action ran in the background after Face ID unlock (appState = background), loaded the device key and signed in 23 ms; handler total 29 ms. The network leg (challenge, POST) was not exercised. Remote delivery BLOCKED. |
| Tailscale / network leg | **NOT RUN, with a finding**: the Mac's Tailscale CLI is configured with a custom control server (`--login-server=https://headscale.kushvinth.com`) and is stopped. I did not connect it. A Headscale control server does not provide the `*.ts.net` HTTPS certificates that §18.4 (`tailscale serve --https`) requires. |

## Required architecture changes if the FREE Personal Team is kept (proposals for the owner; nothing applied)

The paid-program dependence was already stated in §0.5; Phase 0 confirms it concretely. Free tier loses all remote delivery, so the product splits by *capability detection*, not by release:

1. **Alert route abstraction.** §7.2's hold condition becomes: hold > 0 only if the device has an *alert route*: (a) a valid APNs registration and authorised notifications (paid), or (b) a live foreground stream (SSE heartbeat within 20 s) reported by the app. Free tier only has (b), so remote approval works only while the app is open; otherwise hold = 0 and Remote Control's own push remains the backstop. This is the existing rule ("never hold a request the owner cannot be told about") extended with route (b).
2. **Notifications without APNs.** While the app is foreground it posts local notifications from the SSE stream; when backgrounded it cannot be told anything (BGAppRefresh is opportunistic and is not an alert path). Claude app's own "Push when actions required" becomes the real alert channel on the free tier.
3. **Live Activity.** Remote start/update is impossible. A local Live Activity updated by the running app goes stale (the spec's stale-date signal still works and honestly says "not reporting"), but it cannot show background status. Keep §13.3's schema and stale logic; start it locally; it activates fully when remote push becomes available.
4. **Widgets/snapshot.** App Group snapshot works; refreshes only from the foreground app and opportunistic BG refresh. Keep the 30-minute "as of" rule.
5. **Time Sensitive:** unavailable; use `.active`. Focus modes can suppress alerts.
6. **Secure Enclave, signed decisions, App Group, keychain group, widget, local notification Deny:** unchanged; all verified.
7. **Keychain access group:** use the wildcard group the free profile provides (`<team>.dev.…shared`); the NSE is irrelevant without push.
8. **Profile expiry:** `make ios-dev` must re-sign and reinstall at most every 7 days; `§15` "build/profile expiry" row becomes a routine weekly event. The daemon should expose `device last seen`/profile-expiry reminders.
9. **Tailscale/HTTPS:** §18.4 needs Tailscale's coordination server for MagicDNS HTTPS certs. With the current Headscale server this is unverified and probably unavailable; options for the owner: use Tailscale's own control plane on this Mac, or serve plain HTTP over the WireGuard tailnet (traffic is already encrypted) and relax ATS for the tailnet host only. Needs an owner decision.
10. **Upgrade path:** enrolling in the paid program later enables APNs, Time Sensitive, remote Live Activity and the NSE without any other change (capability detection already exists after item 1).

---

# Phase 0, third pass: spec corrections, standard tailnet, daemon/network experiments

Decisions applied: stay on the free Personal Team; standard Tailscale control plane; Vector naming. Spec revision 3 (`docs/vector-spec.md`) applies the Phase 0 findings (head start, `native_answered` release via PostToolUse/PostToolUseFailure, "delivered" terminology, interrupt/native-deny → idle, internal SubagentStop filter, bridge-id latch, compact lineage, capability model §0.1, route `foreground`, rename to Vector/`vector`). The rename script was applied to the spec (199 replacements, no residual `mc`/`Mission` tokens).

## Networking: standard Tailscale control plane

| Check | Result | Tag |
|---|---|---|
| Switch Mac from the Headscale server | `tailscale up --login-server=https://controlplane.tailscale.com --reset --force-reauth`, authorised by the owner in the browser; `ControlURL = https://controlplane.tailscale.com`. Mac `100.94.184.102`, iPhone `100.75.130.92` on the same account/tailnet. | OBSERVED |
| MagicDNS + HTTPS certificates | MagicDNS on (`tailbf23e4.ts.net`); `CertDomains` lists `mrithuls-macbook-air.tailbf23e4.ts.net`. | OBSERVED |
| `tailscale serve --bg --https=443 http://127.0.0.1:7317` | Works; reported "tailnet only"; Funnel not enabled. Listener check: only `127.0.0.1:7317`. | OBSERVED |
| TLS | Valid certificate (`ssl_verify=0` from curl; iPhone `URLSession` with default ATS succeeds, no exceptions). First request after enabling serve is slow (certificate issuance, tens of seconds); later requests 25 ms on the Mac. | OBSERVED |
| iPhone → Mac over the tailnet | health 200 in 602 ms (first), 205–466 ms typical; SSE connected in 304–884 ms; first data ≤ ~0.9 s. | OBSERVED |
| Owner identity | `tailscale serve` supplies `Tailscale-User-Login`, `Tailscale-User-Name`, `X-Forwarded-For/Proto/Host`; owner check passes with the owner's login, **403 on loopback without the header**. | OBSERVED |
| Unix socket | A path longer than 104 bytes fails (`bind: invalid argument`); socket created 0600; spec now requires ≤ 100 bytes. | OBSERVED |
| Cleanup | `tailscale serve --https=443 off` ("No serve config"), stub stopped, test socket directory removed. Tailscale stays on the standard tailnet. | — |

## Signed decision over the real path (E17 network leg, E11 end to end)

From the iPhone over HTTPS: challenge → Secure Enclave device-key signature → POST → server-side ECDSA verification in Go with the stored public key → `{"verified":true,"sig_ok":true,"challenge_ok":true}` (205 ms round trip with the app foreground). Lock-screen Deny (phone locked, unlocked with Face ID, action tapped, app handled in background): `didReceive` → sign 20 ms → network 374 ms → **total 397 ms**, server verified. Both OBSERVED. (Local notification; remote delivery remains BLOCKED on the free team.)

## E10 background and resume

- Foreground resume: after backgrounding 35–70 s the app reconnects with `Last-Event-ID`: HTTP 200 in 518 ms, first data ~0.5 s; a 5 min backlog (189 events) replayed in ~0.3 s with no `reset`. OBSERVED.
- BGAppRefresh scheduled twice, **never fired in ~75 minutes** of mixed foreground/background use. Not relied upon (spec already says so); overnight behaviour still UNKNOWN.
- SSE is cancelled by the app when it backgrounds (no error path needed); the 30-minute snapshot rule stands.

## E12 Mac sleep (battery power, `pmset sleepnow`, Mac slept ~2.5 min incl. a dark wake)

- Wake detection: wall-vs-monotonic gap works on macOS (monotonic clock stops during sleep): two wakes detected, `slept_seconds` 69.7 and 87.5 with `mono_gap` 5.0, within one 5 s tick of wake. OBSERVED.
- Claude Code with Remote Control: the session survived, RC stayed "active", and a prompt after wake completed. OBSERVED (CLI).
- **The phone's SSE connection did not error during sleep; it stalled (~85 s with no heartbeat) and then caught up** (events 839 delivered, `hb gap 0.0 s`). The client must therefore detect staleness with a **heartbeat timer (45 s)**, not from a transport error. Added to the spec's existing 45 s rule; no change needed beyond a note.
- Not run: lid-closed, AC-vs-battery comparison, Live Activity stale view after Mac sleep (local activity not wired to the stream in the spike).

## E13 presence

`HIDIdleTime` (ioreg) polled every 5 s: grew linearly to 192 s while the owner was away (`presence=away` at ≥ 90 s), and **reset to 1.0 s on the first key press after wake**. The classification threshold behaves as designed. End-to-end hold routing needs the permanent arbiter (phase 9). OBSERVED (input signal) / UNKNOWN (routing).

## E14 compressed soak (not the day-long soak)

Three concurrent real `claude` sessions, 90 prompts, 93 s wall time, shim fast path → Unix socket → stub: **shim-side event counts equal daemon-side frame counts for every event type (no loss, no spool use)**: UserPromptSubmit 90, Stop 47 (typed prompts queue behind running turns), PreToolUse 42, PostToolUse 42, SessionStart/End 3 each, SubagentStop 2 (+600 from the latency benchmark in the same run). Shim spawn-to-exit latency over 600 spawns each: **socket path p50 2.6 ms, p95 2.9 ms, p99 4.2 ms** (one 667 ms outlier), **spool fallback p50 2.6 ms, p99 2.9 ms**, baseline `/usr/bin/true` p50 1.4 ms. Against the spec budget (p99 < 15 ms) this passes. All frames (600/600) reached the daemon and all (600/600) reached the spool when the daemon was down. OBSERVED. The full working-day soak (E14 as written) needs the permanent daemon and stays a phase 18 item.

## Phase 0 status

| ID | Final Phase 0 status |
|---|---|
| E1–E8 | Done (first pass). |
| E9, E15, E16 | BLOCKED (free-tier limitation); designed for dormant route `apns`. |
| E10 | Foreground resume OBSERVED; BGAppRefresh unobserved (overnight UNKNOWN). |
| E11 | Done except biometry-change, reboot and iOS-update persistence (needs owner enrolment change / reboot / OS update). |
| E12 | Done for sleep/wake/RC/wake detection; lid-closed and AC/battery comparison not run. |
| E13 | Input signal OBSERVED; routing waits for the arbiter. |
| E14 | Compressed soak done; day-long soak is phase 18. |
| E17 | Local-notification Deny with full network round trip OBSERVED (397 ms); remote delivery BLOCKED. |
| Tailnet / HTTPS | OBSERVED on the standard control plane. |
