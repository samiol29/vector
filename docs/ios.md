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
