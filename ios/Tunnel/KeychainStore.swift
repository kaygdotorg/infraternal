/// The extension's keychain record for its saved enrollment (#580).

import Foundation
import Security

/// A keychain call that failed, with the system's status code.
struct KeychainError: Error {
    /// The `OSStatus` the keychain returned.
    let status: OSStatus
}

/// One generic-password item that only this extension can read.
///
/// No access group is named, so the item belongs to the extension's own
/// application identifier, which the containing app does not share. It never
/// syncs or moves to another device, and it can be read after the first unlock,
/// so a locked phone can still reconnect.
final class KeychainStore: SecretStore {
    /// The attributes that select the item.
    static var selector: [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "InfraternalTunnel.enrolment",
            kSecAttrAccount as String: "device",
            kSecAttrSynchronizable as String: false,
            kSecUseDataProtectionKeychain as String: true,
        ]
    }

    /// The attributes written with the record, on creation and on every update.
    static func contents(_ data: Data) -> [String: Any] {
        [
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
            kSecValueData as String: data,
        ]
    }

    /// Reads the record.
    func read() throws -> Data? {
        var query = Self.selector
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = result as? Data else {
            throw KeychainError(status: status)
        }
        return data
    }

    /// Updates the item, or adds it when there is none.
    func write(_ data: Data) throws {
        var status = SecItemUpdate(Self.selector as CFDictionary, Self.contents(data) as CFDictionary)
        if status == errSecItemNotFound {
            let item = Self.selector.merging(Self.contents(data)) { _, new in new }
            status = SecItemAdd(item as CFDictionary, nil)
        }
        guard status == errSecSuccess else { throw KeychainError(status: status) }
    }

    /// Deletes the item.
    func erase() throws {
        let status = SecItemDelete(Self.selector as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw KeychainError(status: status)
        }
    }
}
