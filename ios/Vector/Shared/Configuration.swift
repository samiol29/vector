import Foundation

/// Identifiers derived from the bundle, never hard-coded to a person or team. The App Group is `group.<bundle id>`
/// (spec §16.1: `group.<bundle prefix>.vector`, with the bundle id `<prefix>.vector`).
enum Configuration {
    static var bundleID: String {
        Bundle.main.bundleIdentifier ?? "dev.vector"
    }

    static var appGroup: String {
        "group.\(bundleID)"
    }

    static var appVersion: String {
        let v = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "0"
        let b = Bundle.main.infoDictionary?["CFBundleVersion"] as? String ?? "0"
        return "\(v) (\(b))"
    }

    /// Keychain access group: `<TeamID>.<bundle id>`, read from the signed entitlement prefix at runtime.
    static var keychainAccessGroup: String? {
        guard let prefix = Bundle.main.object(forInfoDictionaryKey: "AppIdentifierPrefix") as? String, !prefix.isEmpty else { return nil }
        return prefix + bundleID
    }
}
