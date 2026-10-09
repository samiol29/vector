import Foundation
import VectorKit

/// App-only conveniences; the identifiers themselves come from `AppIdentity` (shared with the extensions).
enum Configuration {
    static var bundleID: String {
        AppIdentity.bundleID
    }

    static var appGroup: String {
        AppIdentity.appGroup
    }

    static var appVersion: String {
        let v = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "0"
        let b = Bundle.main.infoDictionary?["CFBundleVersion"] as? String ?? "0"
        return "\(v) (\(b))"
    }
}
