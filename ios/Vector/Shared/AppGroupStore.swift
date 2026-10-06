import Foundation

/// The App Group container. Phase 15 only proves it works and keeps the non-secret last snapshot marker there; the widget
/// and Live Activity extensions (Phase 15b) read the same container. No secret is ever written here.
struct AppGroupStore {
    let groupID: String
    var containerURL: URL? {
        FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: groupID)
    }

    var defaults: UserDefaults? {
        UserDefaults(suiteName: groupID)
    }

    /// Writes and reads back a marker file; used by Settings → Diagnostics on a real device.
    func selfTest() -> Bool {
        guard let dir = containerURL else { return false }
        let f = dir.appendingPathComponent("vector-selftest")
        do {
            try Data("ok".utf8).write(to: f, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
            let ok = (try? Data(contentsOf: f)) == Data("ok".utf8)
            try? FileManager.default.removeItem(at: f)
            return ok
        } catch { return false }
    }
}
