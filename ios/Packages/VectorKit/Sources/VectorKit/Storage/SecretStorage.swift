import Foundation
import Security

/// The narrow Keychain surface Vector needs. Values are opaque bytes.
public protocol SecretStorage: Sendable {
    func set(_ value: Data, for key: String) throws
    func get(_ key: String) throws -> Data?
    func delete(_ key: String) throws
}

public enum SecretStorageError: Error, Equatable, Sendable { case status(Int32) }

/// In-memory storage for tests and previews.
public final class MemorySecretStorage: SecretStorage, @unchecked Sendable {
    private let lock = NSLock()
    private var items: [String: Data] = [:]
    public init() {}
    public func set(_ value: Data, for key: String) throws {
        lock.withLock { items[key] = value }
    }

    public func get(_ key: String) throws -> Data? {
        lock.withLock { items[key] }
    }

    public func delete(_ key: String) throws {
        _ = lock.withLock { items.removeValue(forKey: key) }
    }

    public var keys: [String] {
        lock.withLock { Array(items.keys) }
    }
}

/// The iOS Keychain: generic passwords, this device only, readable after first unlock, never synced, never in backups.
public struct KeychainStorage: SecretStorage {
    public let service: String
    public let accessGroup: String?
    public init(service: String = "dev.vector.app", accessGroup: String? = nil) {
        self.service = service
        self.accessGroup = accessGroup
    }

    private func query(_ key: String) -> [String: Any] {
        var q: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service, kSecAttrAccount as String: key]
        if let accessGroup {
            q[kSecAttrAccessGroup as String] = accessGroup
        }
        return q
    }

    public func set(_ value: Data, for key: String) throws {
        var q = query(key)
        let update = [kSecValueData as String: value]
        var status = SecItemUpdate(q as CFDictionary, update as CFDictionary)
        if status == errSecItemNotFound {
            q[kSecValueData as String] = value
            q[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            status = SecItemAdd(q as CFDictionary, nil)
        }
        guard status == errSecSuccess else { throw SecretStorageError.status(status) }
    }

    public func get(_ key: String) throws -> Data? {
        var q = query(key)
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var out: CFTypeRef?
        let status = SecItemCopyMatching(q as CFDictionary, &out)
        if status == errSecItemNotFound {
            return nil
        }
        guard status == errSecSuccess else { throw SecretStorageError.status(status) }
        return out as? Data
    }

    public func delete(_ key: String) throws {
        let status = SecItemDelete(query(key) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else { throw SecretStorageError.status(status) }
    }
}
