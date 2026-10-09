import Foundation

/// Reads the entitlements the installed provisioning profile actually grants, so the app reports honestly what this build can do.
/// A free Personal Team profile has no `aps-environment`; nothing is simulated or assumed.
struct ProvisioningProfile {
    let entitlements: [String: Any]

    static func load(bundle: Bundle = .main) -> ProvisioningProfile {
        guard let url = bundle.url(forResource: "embedded", withExtension: "mobileprovision"), let data = try? Data(contentsOf: url),
              let start = data.range(of: Data("<?xml".utf8)), let end = data.range(of: Data("</plist>".utf8)) else { return .init(entitlements: [:]) }
        let xml = data.subdata(in: start.lowerBound ..< end.upperBound)
        guard let plist = try? PropertyListSerialization.propertyList(from: xml, format: nil) as? [String: Any],
              let ent = plist["Entitlements"] as? [String: Any] else { return .init(entitlements: [:]) }
        return .init(entitlements: ent)
    }

    var allowsRemotePush: Bool {
        entitlements["aps-environment"] != nil
    }

    var allowsTimeSensitive: Bool {
        entitlements["com.apple.developer.usernotifications.time-sensitive"] as? Bool == true
    }

    var expiry: Date? {
        guard let url = Bundle.main.url(forResource: "embedded", withExtension: "mobileprovision"), let data = try? Data(contentsOf: url),
              let start = data.range(of: Data("<?xml".utf8)), let end = data.range(of: Data("</plist>".utf8)),
              let plist = try? PropertyListSerialization
              .propertyList(from: data.subdata(in: start.lowerBound ..< end.upperBound), format: nil) as? [String: Any] else { return nil }
        return plist["ExpirationDate"] as? Date
    }
}
