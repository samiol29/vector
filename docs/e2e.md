# End-to-end tests (Phase 16)

Spec §20.1 "Integration", "Permission-flow", "Network-loss", "Mac restart", "Claude restart" and "E2E". Everything here runs the **real binaries**:
`vector daemon` as a subprocess (own data directory, socket and loopback port), `fakeclaude` (a stand-in Claude Code that runs the real
`vector hook` shim, exec form, payload on stdin), and a software phone that speaks the real HTTP/SSE API with real P-256 signatures and the real
pairing code from `vector pair`. Nothing inside the daemon is mocked.

```
make e2e        # go test -tags e2e ./test/e2e/...        (about 50 s)
make e2e-ios    # go test -tags e2eios -run TestIOSSimulator (Xcode; builds the app, boots the Simulator)
```

## Dev switches (non-release builds only; a release binary refuses them)

| Variable | Effect |
|---|---|
| `VECTOR_DEV_PRESENCE=away\|active` | replaces the HID idle reading, so the hold rules run without anyone at the keyboard |
| `VECTOR_DEV_MEMORY_SECRETS=1` | push keys stay in memory; tests never write to the login Keychain |
| `VECTOR_DEV_INSECURE_LOCAL=1` (existing) | no `Tailscale-User-Login` check on loopback (the Simulator reaches the daemon directly) |

## `fakeclaude`

`test/fakeclaude` is a long-lived process reading `{"id","event","payload","bridge"}` lines and answering `{"id","stdout","exit","ms"}`. Being a
separate process, its pid is the parent the shim records, so killing it without a `SessionEnd` is exactly "the terminal was closed".

## Scenario map

| Spec scenario | Test (`test/e2e`) |
|---|---|
| single session happy path; prompts never leave the Mac | `TestHappyPath` |
| 5 concurrent sessions, isolation and per-session order | `TestFiveConcurrentSessionsStayIsolatedAndOrdered` |
| clear / resume / fork lineage | `TestClearResumeAndForkLineage` |
| RC bridge id present | `TestRemoteControlBridgeIDIsExposed` |
| subagent nesting, StopFailure | `TestSubagentNestingAndStopFailure` |
| schema drift (renamed field, new event) | `TestSchemaDriftIsRecordedNotFatal` |
| multi-session ordering (10 sessions, scaled from 10 × 200/min × 10 min) | `TestManySessionsKeepPerSessionOrder` |
| hold → signed allow | `TestHoldThenSignedAllowReachesTheShim` |
| hold → signed deny + interrupt | `TestHoldThenSignedDenyInterrupt` |
| allow signed with the device key (rejected) | `TestAllowSignedWithTheDeviceKeyIsRefusedAndTheRequestStaysHeld` |
| input_hash mismatch (422), tampered / stale statement | `TestInputChangedAndTamperedStatementsAreRefused` |
| duplicate POST with the same key | `TestDuplicatePostWithTheSameKeyReplaysTheResult` |
| hold → timeout; decision after expiry | `TestTimeoutFallsBackToTheNativePrompt` |
| presence active → hold 0 | `TestOwnerAtTheDeskIsNeverHeld` |
| no reachable phone → hold 0 (nothing paired, no stream, read-only device) | `TestNoReachablePhoneMeansNoHold` |
| an open stream alone is a reachable phone (route `foreground`) | `TestAnOpenStreamAloneIsAReachablePhone` |
| native_answered during the hold | `TestNativeAnswerDuringTheHoldReleasesTheShim` |
| two concurrent requests, same session | `TestTwoConcurrentRequestsOfOneSessionAreIndependent` |
| malformed suggestions hide allow_session_rule | `TestSuggestionsDecideWhatIsOffered` |
| daemon killed mid-hold (shim prints nothing) | `TestDaemonKilledMidHoldLeavesTheShimQuiet` |
| SSE gap-free resume; unusable cursor → reset | `TestStreamResumesWithoutGapOrDuplicate`, `TestACursorTheServerCannotHonourForcesAResetAndASnapshot` |
| revocation cuts token and stream | `TestRevokedDeviceLosesTheTokenAndTheStreamAtOnce` |
| clean shutdown releases held requests | `TestCleanShutdownReleasesHeldRequestsAndExitsZero` |
| Mac restart: `kill -9` with a spool backlog, replay, pending → released(daemon_restart) | `TestMacRestartKeepsEveryHookReplaysTheSpoolAndReleasesPendingRequests` |
| Claude restart: exit without SessionEnd → lost; resume → process_changed | `TestClaudeExitWithoutSessionEndIsLostThenProcessChanged` |
| iOS: pair, see sessions, receive a request, Deny, background → foreground, daemon restart recovery | `TestIOSSimulator` + `VectorUITests/VectorE2ETests` |

### Interpretation recorded

Spec §20.1 says "notifications unauthorised → hold 0". On route `foreground` (free team) a request is deliverable whenever an authenticated stream
is open, because the phone decides in the app's Approvals screen; notification authorisation only gates route `apns` (`internal/notify/route.go`).
`TestAnOpenStreamAloneIsAReachablePhone` pins that behaviour.

## What this suite does not cover

* **Push**: `fakeapns` header/JWT/payload/Live Activity assertions stay in `internal/apns`, `internal/notify` and `internal/liveactivity` (in-process,
  fake clock). Simulator push (`.apns` files) needs a paid-team build path and is not part of the free-team baseline.
* **Face ID and the Secure Enclave**: the Simulator has neither. The UI suite uses software keys (`SimulatorKeyFactory`, compiled only for Simulator
  builds); Allow-with-Face-ID and the enclave key paths were validated on the physical iPhone in Phases 15 and 15b.
* **Scale**: the multi-session test is scaled down; the 72 h soak and performance budgets are Phase 17.

## iOS Simulator suite

`make e2e-ios` builds the app for the Simulator (signed ad hoc, so the Keychain works), starts a real daemon (`VECTOR_DEV_INSECURE_LOCAL=1`, loopback only)
and a fakeclaude session, and runs `VectorUITests`: pair by typing the address and the one-time code, see the live session, receive a real
`PermissionRequest` through the real shim, open it in Approvals and tap **Deny** (the daemon verifies the signed decision and the shim prints the deny),
send the app to the background and back, then restart the daemon and watch the quiet "reconnecting" banner clear by itself.

Simulator-only affordances (absent from device builds by compilation, not configuration): software P-256 keys (`SimulatorKeyFactory`), plain `http` to a
loopback address (`Endpoint.allowsLoopbackHTTP`) and a loopback-only App Transport Security exception (`Info-Simulator.plist`, chosen by SDK).
The suite starts each run by unpairing a leftover pairing, because the Simulator keeps the app's Keychain between runs.

`performAccessibilityAudit` runs on the pairing screen for element descriptions, hit regions, traits and element detection. Contrast, Dynamic Type and
clipped-text categories are **not** asserted: on that Form Apple's audit reports only the system's own section titles, footers and placeholder greys.
They are not covered by the XCUITest suite and were not separately verified: a known gap (Dynamic Type XXXL layout and VoiceOver review belong to the device pass of Phase 18).
