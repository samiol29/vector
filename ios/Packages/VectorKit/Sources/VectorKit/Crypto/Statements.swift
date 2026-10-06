import CryptoKit
import Foundation

/// The byte strings Vector signs. They mirror `internal/auth/devicekey` exactly; the Go side verifies them.
public enum Statements {
    public static let decisionType = "vector.decision"
    public static let decisionVersion = 1

    public static func sha256Hex(_ data: Data) -> String {
        Data(SHA256.hash(data: data)).hex
    }

    /// `"vector-pair-v1|" + code + "|" + sha256hex(devicePub ‖ approvalPub)`
    public static func pairing(code: String, devicePub: Data, approvalPub: Data) -> Data {
        Data("vector-pair-v1|\(code)|\(sha256Hex(devicePub + approvalPub))".utf8)
    }

    /// `"vector-session-v1|" + device_id + "|" + challenge + "|" + issued_at`
    public static func session(deviceID: String, challenge: String, issuedAt: Int64) -> Data {
        Data("vector-session-v1|\(deviceID)|\(challenge)|\(issuedAt)".utf8)
    }

    /// `"vector-rekey-v1|" + code + "|" + sha256hex(newApprovalPub)`
    public static func rekey(code: String, approvalPub: Data) -> Data {
        Data("vector-rekey-v1|\(code)|\(sha256Hex(approvalPub))".utf8)
    }

    /// `"sha256:" + lowercase hex of the note's UTF-8 bytes`
    public static func noteHash(_ note: String) -> String {
        "sha256:" + sha256Hex(Data(note.utf8))
    }

    /// The exact bytes that get signed for a decision. The server parses these bytes, so no canonicalisation is needed.
    public static func decision(deviceID: String, key: KeyPurpose, requestID: String, kind: DecisionKind, inputHash: String,
                                note: String?, challenge: String, issuedAt: Int64) throws -> Data {
        // Built member by member so an absent note is omitted, not sent as null (the server parser is strict).
        var o: [String: Any] = ["v": decisionVersion, "typ": decisionType, "device_id": deviceID, "key": key.rawValue, "request_id": requestID,
                                "kind": kind.rawValue, "input_hash": inputHash, "challenge": challenge, "issued_at": issuedAt]
        if let note {
            o["note_sha256"] = noteHash(note)
        }
        return try JSONSerialization.data(withJSONObject: o, options: [.sortedKeys, .withoutEscapingSlashes])
    }
}
