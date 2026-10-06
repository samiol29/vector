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
        let c = UNMutableNotificationContent()
        let project = p.projectName ?? "Claude Code"
        c.title = "Permission needed · \(project)"
        c.body = "\(p.toolName): \(Self.summary(p))"
        c.categoryIdentifier = Self.permissionCategory
        c.userInfo = ["permission_id": p.id]
        c.sound = .default
        c.threadIdentifier = p.sessionID
        try? await center.add(UNNotificationRequest(identifier: "perm-\(p.id)", content: c, trigger: nil))
    }

    func permissionResolved(id: String) async {
        center.removeDeliveredNotifications(withIdentifiers: ["perm-\(id)"])
    }

    func turnCompleted(sessionTitle: String?) async {
        let c = UNMutableNotificationContent()
        c.title = "Claude finished"
        c.body = sessionTitle ?? "A session is ready for you."
        try? await center.add(UNNotificationRequest(identifier: "turn-\(UUID().uuidString)", content: c, trigger: nil))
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
        guard let id = response.notification.request.content.userInfo["permission_id"] as? String else { return }
        switch response.actionIdentifier {
        case Self.denyAction: await handler?(id, .deny)
        case Self.denyInterruptAction: await handler?(id, .denyInterrupt)
        default: onOpenPermission?(id)
        }
    }
}
