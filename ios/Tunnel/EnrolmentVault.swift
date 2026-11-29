/// Keeps the extension's one enrollment between tunnel starts (#580).
///
/// Nothing here imports NetworkExtension or the Rust bindings, so
/// `scripts/ios/test-tunnel` can drive it with a store in memory.

import Foundation

/// What a tunnel start needs to come back without a new approval.
///
/// It holds no private key: on a device `keyHandle` is the Secure Enclave's
/// wrapped handle, which only that device's Enclave can use.
struct SavedEnrolment: Codable, Equatable {
    /// The VPN profile this enrollment was approved for.
    var profile: String
    /// The identity key's handle.
    var keyHandle: Data
    /// Certificates, ids and server names, as Rust serialized them.
    var enrolment: Data
    /// The newest server certificate time accepted, in Unix seconds.
    var serverLeaf: Int64?
}

/// One secret record in protected storage.
protocol SecretStore: AnyObject {
    /// The record, or nil when none was written.
    func read() throws -> Data?
    /// Replaces the record.
    func write(_ data: Data) throws
    /// Removes the record. Succeeds when there is none.
    func erase() throws
}

/// Decides what is saved, and when the saved enrollment may still be used.
final class EnrolmentVault: @unchecked Sendable {
    /// Where the record lives.
    private let store: SecretStore
    /// Serializes each read and the write that depends on it.
    private let lock = NSLock()

    /// Keeps the enrollment in `store`.
    init(store: SecretStore) { self.store = store }

    /// The saved enrollment for `profile`.
    ///
    /// One saved for another profile, or unreadable, is erased: its profile was
    /// removed or the app was reinstalled. A store that cannot be read throws and
    /// keeps its record.
    func load(profile: String) throws -> SavedEnrolment? {
        try lock.withLock {
            guard let data = try store.read() else { return nil }
            guard let saved = try? JSONDecoder().decode(SavedEnrolment.self, from: data),
                  saved.profile == profile else {
                try store.erase()
                return nil
            }
            return saved
        }
    }

    /// Replaces the saved enrollment.
    func save(_ saved: SavedEnrolment) throws {
        try lock.withLock { try store.write(JSONEncoder().encode(saved)) }
    }

    /// Records a newer server certificate time for the enrollment using `keyHandle`.
    /// A write that fails leaves the older value, which only delays the protection.
    func raiseServerLeaf(_ value: Int64, for keyHandle: Data) {
        lock.withLock {
            guard var saved = current(), saved.keyHandle == keyHandle,
                  value > (saved.serverLeaf ?? Int64.min) else { return }
            saved.serverLeaf = value
            if let data = try? JSONEncoder().encode(saved) { try? store.write(data) }
        }
    }

    /// Erases the saved enrollment if it is the one using `keyHandle`, so an ended
    /// enrollment cannot remove the one that replaced it.
    func forget(keyHandle: Data) {
        lock.withLock {
            if current()?.keyHandle == keyHandle { try? store.erase() }
        }
    }

    /// Erases whatever is saved.
    func forgetAll() {
        lock.withLock { try? store.erase() }
    }

    /// The saved record, if it can be read. The caller holds the lock.
    private func current() -> SavedEnrolment? {
        guard let data = try? store.read() else { return nil }
        return try? JSONDecoder().decode(SavedEnrolment.self, from: data)
    }
}
