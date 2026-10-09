import CryptoKit
import Foundation

/// The encrypted alert payload of spec §13.2 (`vector` member of an APNs alert): AES-256-GCM with the per-device push key,
/// AAD `"vector-push-v1|" + device_id`. Used by the Notification Service Extension. Everything fails closed: any problem is `nil`,
/// and the extension then leaves the generic placeholder untouched. Plaintext is never logged or stored by this type.
public enum PushDecryptor {
    public static let maxEnvelope = 8192

    /// `pushKey` is the 32 bytes returned once at pairing. `userInfo` is the notification's payload.
    public static func open(userInfo: [AnyHashable: Any], deviceID: String, pushKey: Data) -> PushPlaintext? {
        guard let raw = userInfo["vector"], JSONSerialization.isValidJSONObject(raw), let data = try? JSONSerialization.data(withJSONObject: raw),
              data.count <= maxEnvelope,
              let env = try? JSONDecoder().decode(PushEnvelope.self, from: data) else { return nil }
        return open(env, deviceID: deviceID, pushKey: pushKey)
    }

    public static func open(_ env: PushEnvelope, deviceID: String, pushKey: Data) -> PushPlaintext? {
        guard env.v == 1, pushKey.count == 32, !deviceID.isEmpty, let nonce = Data(base64Encoded: env.n), nonce.count == 12,
              let sealed = Data(base64Encoded: env.c), sealed.count > 16, sealed.count <= maxEnvelope else { return nil }
        do {
            let box = try AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: nonce), ciphertext: sealed.dropLast(16), tag: sealed.suffix(16))
            let plain = try AES.GCM.open(box, using: SymmetricKey(data: pushKey), authenticating: Data("vector-push-v1|\(deviceID)".utf8))
            let alert = try JSONDecoder().decode(PushPlaintext.self, from: plain)
            return validate(alert)
        } catch { return nil }
    }

    /// Bounded and link-safe: titles and bodies are capped, and a link must be a Vector deep link.
    static func validate(_ a: PushPlaintext) -> PushPlaintext? {
        guard a.t.count <= 120, a.b.count <= 300, a.k.count <= 40 else { return nil }
        if let u = a.u {
            guard let url = URL(string: u), DeepLink(url) != nil else { return nil }
        }
        return a
    }
}
