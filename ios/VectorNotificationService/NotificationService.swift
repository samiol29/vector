import Foundation
import UserNotifications
import VectorKit
import WidgetKit

/// Enriches encrypted APNs alerts (`mutable-content: 1`): decrypts the `vector` envelope with the per-device push key from the shared
/// Keychain group and replaces the generic title and body. On this free-team build no remote alert ever arrives, so this extension is
/// built, signed and ready but idle; the same code runs unchanged under a paid team.
///
/// Fail closed: any problem (no key, wrong device, bad envelope, unsafe link) leaves the generic placeholder untouched. Nothing the
/// extension handles (key, plaintext, token) is logged or persisted; the only thing it writes is the privacy-safe count snapshot.
final class NotificationService: UNNotificationServiceExtension {
    private var handler: ((UNNotificationContent) -> Void)?
    private var best: UNMutableNotificationContent?

    override func didReceive(_ request: UNNotificationRequest, withContentHandler contentHandler: @escaping (UNNotificationContent) -> Void) {
        handler = contentHandler
        let content = (request.content.mutableCopy() as? UNMutableNotificationContent) ?? UNMutableNotificationContent()
        best = content
        guard let alert = Self.decrypt(request.content.userInfo) else { contentHandler(content); return }
        content.title = alert.t
        content.body = alert.b
        if let u = alert.u {
            content.userInfo["url"] = u
        }
        if let rid = alert.rid {
            content.userInfo["permission_id"] = rid
        }
        content.badge = NSNumber(value: alert.counts.awaiting)
        Self.updateCounts(alert)
        contentHandler(content)
    }

    /// The system is about to kill the extension: deliver what we have (the placeholder if decryption did not finish).
    override func serviceExtensionTimeWillExpire() {
        if let best, let handler {
            handler(best)
        }
    }

    static func decrypt(_ userInfo: [AnyHashable: Any]) -> PushPlaintext? {
        let storage = KeychainStorage(service: "dev.vector.app", accessGroup: AppIdentity.keychainAccessGroup)
        guard let pairingData = try? storage.get("pairing"), let pairing = try? JSONDecoder().decode(StoredPairing.self, from: pairingData),
              let keyData = try? storage.get("push.key"), let b64 = String(data: keyData, encoding: .utf8),
              let key = Data(base64Encoded: b64) else { return nil }
        return PushDecryptor.open(userInfo: userInfo, deviceID: pairing.deviceID, pushKey: key)
    }

    static func updateCounts(_ a: PushPlaintext) {
        guard let dir = AppIdentity.snapshotDirectory else { return }
        let store = FileSnapshotStore(directory: dir)
        let old = store.read()
        let new = SurfaceSnapshot(generatedAt: Date(), link: old.link, health: old.health, sessions: old.sessions, working: a.counts.working,
                                  attention: old.attention, approvals: a.counts.awaiting, label: old.label, lastSeq: old.lastSeq)
        try? store.write(new)
        WidgetCenter.shared.reloadAllTimelines()
    }
}
