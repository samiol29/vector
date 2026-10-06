# Presence (`internal/presence`)

Implements spec §7.2 ("desk-presence routing"), §14 and phase 8. Presence answers one question for the arbiter: *is the owner at the Mac?* If yes, a permission request is not held and the native prompt appears with no added latency.

| Input | Source | Rule |
|---|---|---|
| HID idle | `ioreg -c IOHIDSystem`, key `HIDIdleTime` (nanoseconds), polled every 5 s (OBSERVED in phase 0, E13) | `idle < presence_idle_seconds` (default 90 s) → **active**; otherwise **away** |
| Marker file | `presence_marker` (default `~/.vector-present`), created and removed by a Shortcut or screen-lock listener | file exists → **active**, whatever the idle time |

The argv is the constant `ioreg -c IOHIDSystem` with a 2 s timeout; nothing reachable from the API chooses a command.

## Unknown

A reading that cannot be trusted is never read as "away". A failed poll keeps the previous answer; after three intervals (15 s) without a good reading, or before the first poll, the state is **unknown**, and `Active()` returns true for it. The arbiter therefore holds nothing and the native prompt shows at once (§7.1 principle 2). A present marker counts as a good reading even when `ioreg` fails. The spec defines no marker staleness, so none is invented: a forgotten marker only ever pushes toward the native prompt.

## Interface

`Presence { Active() bool; Subscribe() <-chan bool }` as in §17. `Subscribe` delivers the new `Active()` value on every change, keeps only the newest pending value for a slow receiver, and closes the channel when the monitor stops. `State()` returns the detail (`active|away|unknown`, last idle, marker) for `GET /health`, whose enum has no `unknown`; the health aggregator (phase 13) decides how to render it.

`Monitor.Run(ctx)` polls once immediately, then on each tick, and stops (ticker, subscriptions) when `ctx` ends; nothing polls while the daemon is stopped. The platform boundary (`Source`, marker probe, ticker, clock) is injected, so the tests never depend on the machine's real idle time.
