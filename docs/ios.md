# The Vector iPhone app (Phase 15)

A native SwiftUI client (Swift 6, iOS 18, no third-party packages) of the Mac daemon. It is an observability and control layer: it shows
session state, health, git/check summaries and pending permission requests, and it sends signed decisions. It never reads transcripts.

## Layout

| Path | What |
|---|---|
| `ios/Packages/VectorKit` | Models (generated), `Endpoint` (https-only), `APIClient`, SSE parser/stream, `SessionAuth` (pairing, tokens, re-key), `DecisionService`, `AppStore` (Observation), Keychain wrapper, Secure Enclave signer. Tested with `swift test`. |
| `ios/Vector` | App: pairing, sessions, approvals, health, settings, local notifications. |
| `ios/VectorTests` | App unit tests (simulator/device). |
| `ios/tools/generate_project.rb` | Regenerates `Vector.xcodeproj` (`GEM_PATH=$(gem env gempath) ruby ios/tools/generate_project.rb`). |

## Build and install (free Apple Personal Team)

1. `cp ios/Local.xcconfig.example ios/Local.xcconfig` and set `DEVELOPMENT_TEAM` (Xcode → Settings → Accounts). If Xcode reports the bundle id
   is taken, change `PRODUCT_BUNDLE_IDENTIFIER` there; the App Group (`group.<bundle id>`) and Keychain group follow it.
2. On the iPhone enable **Developer Mode** (Settings → Privacy & Security), connect it, unlock it and trust the Mac.
3. `xcodebuild -project ios/Vector.xcodeproj -scheme Vector -destination 'id=<UDID>' -allowProvisioningUpdates build`, or press Run in Xcode.
4. First launch: Settings → General → VPN & Device Management → trust your developer profile. A free profile expires after 7 days:
   rebuild and reinstall; pairing survives only while the Keychain items survive (otherwise re-pair).

Entitlements are the free-team baseline only: App Groups and Keychain access groups.

## Pairing and authentication

`vector pair` on the Mac prints a code and the Mac's `https://<name>.ts.net` address (no QR image in this phase). Enter both in the app.
The iPhone creates two P-256 keys **inside the Secure Enclave** (device key: `privateKeyUsage`; approval key:
`privateKeyUsage + biometryCurrentSet`), proves possession of both (Face ID once, for the approval key) and registers only the public keys.
Private keys are never exported; the Keychain holds opaque, device-bound key blobs (`AfterFirstUnlockThisDeviceOnly`). The app refuses to
pair without a Secure Enclave and never falls back to software keys.

Access tokens last 15 minutes, have no refresh token and are never written to a URL, log or UserDefaults: the app renews silently by
signing a fresh server challenge with the device key. A 401 renews once and retries; revocation returns the app to pairing.

## Decisions

Deny and Deny + stop are signed with the **device key** (no Face ID, so they work from a notification). Allow once, Allow for this session
and Allow + accept edits are signed with the **approval key**: Face ID is required, a cancelled or failed Face ID sends nothing and the
request stays pending. Only kinds listed in the request's `offered` set are sent. Race outcomes (already answered, expired, released to the
Mac's prompt, another device first) are shown as states. "Delivered" means the daemon forwarded it; Claude Code may have answered first.
If the approval key is rejected (Face ID enrolment changed) use `vector rekey <device-id>` on the Mac and Settings → Re-key.

## Stream, reconnect and offline

`GET /api/v1/stream` with `Last-Event-ID` (the cursor persisted in UserDefaults; it is not a secret). Events only say *that* something
changed; the app refetches the authoritative `/snapshot`. A `reset` triggers a snapshot and resume from its `last_seq`. Reconnects back
off 1, 2, 4 … 30 s. Liveness comes from heartbeats (live < 20 s, stale ≥ 45 s), not from transport errors, because a sleeping Mac only
stalls the connection. The stream is held only in the foreground (plus the short grace iOS grants after leaving); on foregrounding the app
reconnects and reconciles. Offline states are distinct: no network, Mac unreachable (Tailscale), daemon unavailable, secure-connection
failure, server error, authentication required. Last known state is kept through outages. TLS validation is never relaxed and only https
endpoints are accepted.

## Local notifications

Permission requests raise a local notification with **Deny**, **Deny + stop** and **Review** actions (no Allow action by design). They are
delivered while the app is running or just after it is left. Remote push, Time Sensitive notifications, the Notification Service
Extension, widgets and Live Activities need a paid Apple Developer account and are Phase 15b; nothing in Phase 15 depends on them.

## Troubleshooting

- *Can't reach your Mac*: Tailscale must be connected on both devices; `vector doctor` on the Mac checks Serve, certificates and the daemon.
- *Pairing code not accepted*: codes last 5 minutes and work once; run `vector pair` again.
- *Approvals stopped working after a Face ID change*: `vector rekey <device-id>`, then Settings → Re-key approval key.
- *App won't launch after a week*: the free development profile expired; reinstall.
- *Clock error on approve*: set date & time to automatic (decisions are valid only within two minutes of the Mac's clock).

## Phase 15b: device surfaces

| Surface | Implementation | Notes |
|---|---|---|
| Shared snapshot | `SurfaceSnapshot` (`snapshot.json` in `<App Group>/Library/`) written atomically by the app (and the notification extension for counts) | Counts, a link state, a health word and one label (≤ 40 chars, control characters stripped). ≤ 4 KB; missing, oversized or corrupt reads as *offline*. No transcript, prompt, command, path, token or key can be represented. |
| Widgets | `VectorWidgets`: `systemSmall`, `accessoryRectangular`, `accessoryInline`; `WidgetPresentation` holds the rules | Read only the snapshot (no network, Keychain or keys). Anything not confirmed live says "as of hh:mm"; older than 30 min is *stale*. Timeline: now, when "live" lapses, when "stale" starts, then a 15 min reload. Not remotely pushed (free team). |
| Live Activity | `VectorAttributes` (content state is the daemon's `LiveActivityContentState`), `ContentStateBuilder` (the daemon's rules: ≤ 3 rows, most urgent first, labels per privacy mode, 40 chars), `LiveActivityManager` | Local lifecycle only: one activity (duplicates ended), update on change at most every 5 s plus a 4 min heartbeat, stale-date now + 6 min, end after 10 idle minutes, user dismissal honoured until something is live again, rotate at 7 h 45 min. Reconciled on every foreground. Revocation/unpair ends it. |
| Notification Service Extension | `VectorNotificationService` + `PushDecryptor` (AES-256-GCM, AAD `vector-push-v1|<device id>`, tested against the Go-produced vectors) | Built and signed, **idle on this free team** (no remote alerts arrive). Fails closed: any problem leaves the placeholder. Reads the push key from the shared Keychain group; never logs or stores plaintext; only writes the count snapshot. Links must be `vector://` deep links. |
| Local notifications | `Notifier` | Categories: Deny and Deny + stop (device key, no Face ID), Review. **No Allow action exists.** One alert per request (dedupe), stale ones removed on every reconcile, replayed history is silent, "finished" replaces per session. |
| Deep links | `DeepLink`: `vector://inbox`, `sessions`, `health`, `permissions/<ULID>`, `pair?u=&c=` | Closed set; pairing only pre-fills the form. |
| App Intents | *Open approvals*, *Open sessions* (navigation only) | Deliberately minimal: a shortcut cannot host the full request and Face ID, so there is no approve/deny/command/prompt intent. |
| QR pairing | `vector pair` draws `vector://pair?u=<https address>&c=<code>` (Go encoder `internal/qr`); the app scans it with AVFoundation (Apple frameworks) | Payload is the address and the one-time code only. It pre-fills the normal form; pairing, Face ID and key creation are unchanged. Use the scanner inside Vector: the system Camera does not recognise the `vector://` scheme. |
| Connection UX | `ConnectionPresentation`, `AppStore` | "Vector is reconnecting" rather than transport errors; `Retry-After` honoured; backoff 1–30 s; the snapshot refetch is debounced (1 s) so an event backlog costs one request, not one per event. |
| Capabilities | `DeviceCapabilitiesProvider`, `ProvisioningProfile` | Reported to the daemon and shown in Settings: local vs unsupported-by-profile. The remote path (device-token registration, push-to-start) is an interface only. |

### Free Personal Team: what stays unavailable

Remote push (APNs), remote Live Activity updates and push-to-start, Time Sensitive notifications, and therefore any alert while the app is closed. Widgets
and the Live Activity refresh only while the app runs (or from the last snapshot); the Lock Screen shows what it last knew with its time.
Closed-app alerts come from Claude Code's own Remote Control push.

### Troubleshooting additions

- *Banner Deny did nothing*: the app must be reachable (open or just left); `vector status` shows the daemon, and a `rate_limited` row in `vector audit export` means the phone was refetching too fast (fixed by the debounce).
- *Widget says "as of"*: the app has not confirmed the Mac recently; open Vector.
- *Live Activity missing*: Settings → Face ID & Passcode / Vector → Live Activities must be on; it starts when a session is live and the app is open.

### Not implemented (by decision)

- `BGAppRefreshTask` background refresh (the spec's opportunistic snapshot fetch): no background execution beyond the short grace iOS gives after leaving the app.
- Remote Live Activity start/update tokens and APNs registration (paid team): represented by `ActivityDriver`, `DeviceCapabilities` and the daemon's existing `/push/*` routes, not wired.

### End-to-end

See `docs/e2e.md`: `make e2e` (real daemon + fakeclaude + software phone) and `make e2e-ios` (this app in the Simulator against the same daemon).
