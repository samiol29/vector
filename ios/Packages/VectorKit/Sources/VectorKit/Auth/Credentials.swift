import Foundation

/// What the app persists about its pairing. Everything lives in the Keychain (`SecretStorage`).
public struct StoredPairing: Codable, Equatable, Sendable {
    public var endpoint: Endpoint
    public var deviceID: String
    public var scopes: [Scope]
    public var pairedAt: Date
}

/// Creates and reopens the two Secure Enclave keys. Tests use `SoftwareKeyFactory`.
public protocol KeyFactory: Sendable {
    func generate(_ role: KeyRole) throws -> (signer: any KeySigner, blob: Data)
    func load(_ role: KeyRole, blob: Data) throws -> any KeySigner
    /// Whether keys are hardware-backed (reported by Settings; the app refuses to pair without it on a real device).
    var hardwareBacked: Bool { get }
}

public enum KeyRole: String, Sendable { case device, approval
    public var accessControl: String {
        self == .device ? "privateKeyUsage" : "privateKeyUsage+biometryCurrentSet"
    }
}

import CryptoKit

public struct SoftwareKeyFactory: KeyFactory {
    public init() {}
    public var hardwareBacked: Bool {
        false
    }

    public func generate(_: KeyRole) throws -> (signer: any KeySigner, blob: Data) {
        let k = P256.Signing.PrivateKey()
        return (SoftwareSigner(key: k), k.rawRepresentation)
    }

    public func load(_: KeyRole, blob: Data) throws -> any KeySigner {
        try SoftwareSigner(key: P256.Signing.PrivateKey(rawRepresentation: blob))
    }
}

#if os(iOS)
    public struct SecureEnclaveKeyFactory: KeyFactory {
        public init() {}
        public var hardwareBacked: Bool {
            SecureEnclaveSigner.isAvailable
        }

        public func generate(_ role: KeyRole) throws -> (signer: any KeySigner, blob: Data) {
            let r: SecureEnclaveSigner.Role = role == .device ? .device : .approval
            let reason = role == .device ? "Vector uses this key to identify your iPhone." : "Confirm to approve this action in Claude Code."
            let (s, b) = try SecureEnclaveSigner.generate(role: r, reason: reason)
            return (s, b)
        }

        public func load(_ role: KeyRole, blob: Data) throws -> any KeySigner {
            let r: SecureEnclaveSigner.Role = role == .device ? .device : .approval
            let reason = role == .device ? "Vector uses this key to identify your iPhone." : "Confirm to approve this action in Claude Code."
            return try SecureEnclaveSigner.load(role: r, blob: blob, reason: reason)
        }
    }
#endif

enum StoreKey {
    static let pairing = "pairing"
    static let deviceBlob = "key.device"
    static let approvalBlob = "key.approval"
    static let pushKey = "push.key"
    static let token = "token"
}
