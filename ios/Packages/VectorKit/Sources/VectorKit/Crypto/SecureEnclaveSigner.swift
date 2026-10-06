#if os(iOS)
    import CryptoKit
    import Foundation
    import LocalAuthentication
    import Security

    /// Secure Enclave P-256 keys. The private key is generated inside the enclave and never leaves it; only an opaque,
    /// device-bound `dataRepresentation` is stored (in the Keychain). Two roles, with the access control the server demands:
    /// - device key: `privateKeyUsage` only (so a locked-screen Deny can sign);
    /// - approval key: `privateKeyUsage + biometryCurrentSet` (every signature needs Face ID).
    public struct SecureEnclaveSigner: KeySigner {
        public enum Role: String, Sendable {
            case device, approval
            public var accessControlLabel: String {
                self == .device ? "privateKeyUsage" : "privateKeyUsage+biometryCurrentSet"
            }
        }

        public let role: Role
        private let blob: Data
        private let reason: String
        public let publicKeyX963: Data

        public static var isAvailable: Bool {
            SecureEnclave.isAvailable
        }

        private static func accessControl(_ role: Role) throws -> SecAccessControl {
            let flags: SecAccessControlCreateFlags = role == .device ? [.privateKeyUsage] : [.privateKeyUsage, .biometryCurrentSet]
            var err: Unmanaged<CFError>?
            let protection: CFString = role == .device ? kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly : kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly
            guard let ac = SecAccessControlCreateWithFlags(nil, protection, flags, &err) else {
                throw SigningError.unavailable(err?.takeRetainedValue().localizedDescription ?? "access control")
            }
            return ac
        }

        /// Creates a new key inside the Secure Enclave. Returns the signer and the blob to persist.
        public static func generate(role: Role, reason: String) throws -> (signer: SecureEnclaveSigner, blob: Data) {
            guard SecureEnclave.isAvailable else { throw SigningError.unavailable("This device has no Secure Enclave.") }
            let key = try SecureEnclave.P256.Signing.PrivateKey(accessControl: accessControl(role))
            let blob = key.dataRepresentation
            return (SecureEnclaveSigner(role: role, blob: blob, reason: reason, pub: key.publicKey.x963Representation), blob)
        }

        /// Re-opens a stored key. The public key is read from the enclave without prompting.
        public static func load(role: Role, blob: Data, reason: String) throws -> SecureEnclaveSigner {
            do {
                let ctx = LAContext()
                ctx.interactionNotAllowed = true
                let key = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: blob, authenticationContext: ctx)
                return SecureEnclaveSigner(role: role, blob: blob, reason: reason, pub: key.publicKey.x963Representation)
            } catch {
                throw SigningError.keyInvalidated
            }
        }

        private init(role: Role, blob: Data, reason: String, pub: Data) {
            self.role = role
            self.blob = blob
            self.reason = reason
            self.publicKeyX963 = pub
        }

        public func sign(_ message: Data) async throws -> Data {
            let ctx = LAContext()
            ctx.localizedReason = reason
            ctx.localizedCancelTitle = "Cancel"
            do {
                let key = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: blob, authenticationContext: ctx)
                return try key.signature(for: message).derRepresentation
            } catch let e as LAError {
                throw Self.map(e)
            } catch {
                let ns = error as NSError
                // errSecAuthFailed / user cancel surface from the enclave as Security or LA errors
                if ns.domain == LAError.errorDomain, let code = LAError.Code(rawValue: ns.code) {
                    throw Self.map(LAError(code))
                }
                if ns.domain == NSOSStatusErrorDomain, ns.code == Int(errSecUserCanceled) {
                    throw SigningError.cancelled
                }
                if ns.domain == NSOSStatusErrorDomain, ns.code == Int(errSecAuthFailed) {
                    throw SigningError.biometryFailed
                }
                if ns.domain == NSOSStatusErrorDomain, ns.code == Int(errSecItemNotFound) || ns.code == -25293 {
                    throw SigningError.keyInvalidated
                }
                throw SigningError.unavailable(ns.localizedDescription)
            }
        }

        private static func map(_ e: LAError) -> SigningError {
            switch e.code {
            case .userCancel, .appCancel, .systemCancel: .cancelled
            case .authenticationFailed: .biometryFailed
            case .biometryNotAvailable, .biometryNotEnrolled, .biometryLockout, .passcodeNotSet: .biometryUnavailable
            default: .unavailable(e.localizedDescription)
            }
        }
    }
#endif
