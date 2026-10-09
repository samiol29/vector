import Foundation

/// Identifiers shared by the app and its extensions. Every target's Info.plist carries `VectorAppBundleID` (the app's bundle id, from
/// `APP_BUNDLE_ID` in `ios/Config.xcconfig`), so no bundle id, team or group is hard-coded in source.
public enum AppIdentity {
    public static var bundleID: String {
        Bundle.main.object(forInfoDictionaryKey: "VectorAppBundleID") as? String ?? Bundle.main.bundleIdentifier ?? "dev.vector"
    }

    public static var appGroup: String {
        "group.\(bundleID)"
    }

    /// `<TeamID>.<bundle id>`: the Keychain access group shared by the app and the notification extension.
    public static var keychainAccessGroup: String? {
        guard let prefix = Bundle.main.object(forInfoDictionaryKey: "AppIdentifierPrefix") as? String, !prefix.isEmpty else { return nil }
        return prefix + bundleID
    }

    public static var appGroupDirectory: URL? {
        FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: appGroup)
    }

    /// Where `snapshot.json` lives: `<group container>/Library/`, which (unlike the container root) developer tooling can inspect.
    public static var snapshotDirectory: URL? {
        guard let lib = appGroupDirectory?.appendingPathComponent("Library", isDirectory: true) else { return nil }
        try? FileManager.default.createDirectory(at: lib, withIntermediateDirectories: true)
        return lib
    }
}
