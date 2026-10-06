import CryptoKit
import Foundation

/// Something that holds a P-256 private key it can never export and signs with it.
public protocol KeySigner: Sendable {
    /// 65-byte X9.63 uncompressed public point.
    var publicKeyX963: Data { get }
    /// DER-encoded ECDSA signature over SHA-256 of `message`.
    func sign(_ message: Data) async throws -> Data
}

public enum SigningError: Error, Equatable, Sendable {
    case cancelled // the user dismissed Face ID
    case biometryFailed // Face ID did not match
    case biometryUnavailable
    case keyInvalidated // biometry set changed, or the key is gone: re-key
    case unavailable(String)
}

/// A software key. Used by tests and previews only: the app never falls back to it for a real device.
public struct SoftwareSigner: KeySigner {
    private let key: P256.Signing.PrivateKey
    public init(key: P256.Signing.PrivateKey = P256.Signing.PrivateKey()) {
        self.key = key
    }

    public var publicKeyX963: Data {
        key.publicKey.x963Representation
    }

    public func sign(_ message: Data) async throws -> Data {
        try key.signature(for: message).derRepresentation
    }
}
