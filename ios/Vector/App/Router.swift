import Foundation
import Observation
import VectorKit

/// The single place deep links, notification taps, widget taps and App Intents turn into navigation. Only `DeepLink` values (a closed set)
/// are accepted; a pairing link only pre-fills the form.
@MainActor @Observable
final class Router {
    static let shared = Router()
    var pending: DeepLink?
    var pairingPrefill: PairingPayload?

    func open(_ url: URL) {
        guard let link = DeepLink(url) else { return }
        route(link)
    }

    func route(_ link: DeepLink) {
        if case let .pair(endpoint, code) = link {
            pairingPrefill = PairingPayload(endpoint: endpoint, code: code); return
        }
        pending = link
    }

    func consume() -> DeepLink? {
        defer { pending = nil }; return pending
    }
}
