import Foundation
import UserNotifications
import VectorKit

/// Local notifications only (Phase 15). Remote APNs, Time Sensitive delivery and the Notification Service Extension are Phase 15b
/// and need a paid Apple Developer account. `Notifier` is the one place notification content is built, so the extension can reuse it.
final class Notifier: NSObject, AlertSink, UNUserNotificationCenterDelegate, @unchecked Sendable {
    static let permissionCategory = "PERMISSION"
    static let denyAction = "deny"
    static let denyInterruptAction = "deny_interrupt"
    static let reviewAction = "review"

    /// Set by the app model: (permission id, decision kind) from a notification action.
    var handler: (@Sendable (String, DecisionKind) async -> Void)?
    var onOpenPermission: (@Sendable (String) -> Void)?
    var onOpenLink: (@Sendable (URL) -> Void)?
    private let seen = NSLock()
    private var alerted: Set<String> = []

    private var center: UNUserNotificationCenter {
        .current()
    }

    override init() {
        super.init()
        center.delegate = self
        let cat = Self.makeCategory()
        center.setNotificationCategories([cat])
    }

    /// Deny and Deny + stop sign with the device key (no Face ID), so they may run from the lock screen after unlock; there is deliberately
    /// no Allow action: Allow always happens in the app with the full request visible and Face ID.
    static func makeCategory() -> UNNotificationCategory {
        let deny = UNNotificationAction(identifier: denyAction, title: "Deny", options: [.authenticationRequired, .destructive])
        let interrupt = UNNotificationAction(identifier: denyInterruptAction, title: "Deny + stop", options: [.authenticationRequired, .destructive])
        let review = UNNotificationAction(identifier: reviewAction, title: "Review", options: [.foreground])
        return UNNotificationCategory(identifier: permissionCategory, actions: [deny, interrupt, review], intentIdentifiers: [], options: [])
    }

    func requestAuthorization() async -> Bool {
        await (try? center.requestAuthorization(options: [.alert, .sound, .badge])) ?? false
    }

    func refreshAuthorization() async -> Bool {
        let s = await center.notificationSettings()
        return s.authorizationStatus == .authorized || s.authorizationStatus == .provisional
    }

    // MARK: AlertSink

    func permissionRequested(_ p: Permission) async {
        // one alert per request: a later snapshot that still lists it must not ring again
        let first = seen.withLock { alerted.insert(p.id).inserted }
        guard first, p.state == .pending, p.expiresAt.date > Date() else { return }
        let c = UNMutableNotificationContent()
        let project = p.projectName ?? "Claude Code"
        c.title = "Permission needed · \(project)"
        c.body = "\(p.toolName): \(Self.summary(p))"
        c.categoryIdentifier = Self.permissionCategory
        c.userInfo = ["permission_id": p.id, "url": "vector://permissions/\(p.id)"]
        c.badge = nil
        c.sound = .default
        c.threadIdentifier = p.sessionID
        try? await center.add(UNNotificationRequest(identifier: "perm-\(p.id)", content: c, trigger: nil))
    }

    func permissionResolved(id: String) async {
        center.removeDeliveredNotifications(withIdentifiers: ["perm-\(id)"])
        center.removePendingNotificationRequests(withIdentifiers: ["perm-\(id)"])
    }

    /// Foreground reconciliation: anything delivered for a request that is no longer pending is stale and is removed.
    func reconcile(pending: Set<String>) async {
        let delivered = await center.deliveredNotifications()
        let stale = delivered.map(\.request.identifier).filter { $0.hasPrefix("perm-") && !pending.contains(String($0.dropFirst(5))) }
        if !stale.isEmpty {
            center.removeDeliveredNotifications(withIdentifiers: stale)
        }
        try? await center.setBadgeCount(pending.count)
    }

    func turnCompleted(sessionID: String, sessionTitle: String?) async {
        let c = UNMutableNotificationContent()
        c.title = "Claude finished"
        c.body = sessionTitle.map { String($0.prefix(60)) } ?? "A session is ready for you."
        c.userInfo = ["url": "vector://sessions"]
        c.threadIdentifier = sessionID
        // one entry per session: a newer "finished" replaces the older one instead of stacking
        try? await center.add(UNNotificationRequest(identifier: "turn-\(sessionID)", content: c, trigger: nil))
    }

    static func summary(_ p: Permission) -> String {
        if case let .object(o) = p.inputSummary {
            for k in ["command", "file_path", "path", "url", "pattern"] {
                if case let .string(s)? = o[k] {
                    return String(s.prefix(120))
                }
            }
        }
        return "needs your decision"
    }

    // MARK: UNUserNotificationCenterDelegate

    func userNotificationCenter(_: UNUserNotificationCenter, willPresent _: UNNotification) async -> UNNotificationPresentationOptions {
        [.banner, .sound, .list]
    }

    func userNotificationCenter(_: UNUserNotificationCenter, didReceive response: UNNotificationResponse) async {
        let info = response.notification.request.content.userInfo
        guard let id = info["permission_id"] as? String, id.count == 26 else {
            if let u = info["url"] as? String, let url = URL(string: u) {
                onOpenLink?(url)
            }
            return
        }
        switch response.actionIdentifier {
        case Self.denyAction: await handler?(id, .deny) // device key, no Face ID
        case Self.denyInterruptAction: await handler?(id, .denyInterrupt)
        default: onOpenPermission?(id) // Review and a plain tap open the request; Allow never happens here
        }
    }
}
