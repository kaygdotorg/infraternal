/// Enrollment linkage rules shared by the Mac and iPhone Console views (D427, J1722 P2-D, P3-C).

import Foundation

/// Enrollment state passed to the shared native Console.
enum ConsoleEnrollment: Equatable {
    /// Device status has not been read yet; Console sign-in is blocked until known.
    case unknown
    /// Device is not enrolled; Console sign-in is allowed without a host ID.
    case notEnrolled
    /// Device is enrolled and requires a non-empty `hostId` to bind Console sign-ins.
    case enrolled(hostId: String?)

    /// The non-empty host ID to send with `PersonSignIn`, or `nil` when not enrolled or unknown.
    var hostId: String? {
        guard case let .enrolled(id) = self, let id, !id.isEmpty else { return nil }
        return id
    }

    /// Plain explanation shown when sign-in is blocked because enrollment status or host ID is not ready.
    var signInBlockedReason: String? {
        switch self {
        case .unknown:
            return "Checking this device’s enrollment status before signing in."
        case .notEnrolled:
            return nil
        case let .enrolled(id):
            return (id ?? "").isEmpty ? "Waiting for this device’s enrollment ID before signing in." : nil
        }
    }

    /// Whether sign-in is blocked until enrollment status or host ID is available.
    var blocksSignIn: Bool {
        signInBlockedReason != nil
    }

    /// Whether an active or just-saved Console session must be relinked to match this enrollment.
    ///
    /// Relinks only when enrolled with a non-empty `hostId` that differs from `sessionHostId`.
    /// Transient `.unknown`, `.notEnrolled`, or an enrolled state with a missing/empty `hostId`
    /// keeps the existing sign-in alive.
    func shouldRelink(sessionHostId: String?) -> Bool {
        guard let next = hostId else { return false }
        return sessionHostId != next
    }
}

/// Tracks the current enrollment alongside the active Console session's linked host ID.
struct ConsoleEnrollmentCoordinator: Equatable {
    /// The latest enrollment state reported by the host app.
    private(set) var enrollment: ConsoleEnrollment
    /// Whether a Console session is currently active (including an unlinked session with `nil` host ID).
    private(set) var hasActiveSession = false
    /// The `hostId` bound to the active Console session, if any.
    private(set) var activeSessionHostId: String?

    /// Create a coordinator seeded with the app's current enrollment state.
    init(enrollment: ConsoleEnrollment = .notEnrolled) {
        self.enrollment = enrollment
    }

    /// The non-empty host ID to send with `PersonSignIn`, or `nil` when not enrolled or unknown.
    var hostId: String? {
        enrollment.hostId
    }

    /// Plain explanation shown when sign-in is blocked, or `nil` when sign-in may proceed.
    var signInBlockedReason: String? {
        enrollment.signInBlockedReason
    }

    /// Whether sign-in is currently blocked by unknown enrollment or a missing host ID.
    var blocksSignIn: Bool {
        enrollment.blocksSignIn
    }

    /// Record an updated enrollment state and return `true` when the active session must relink.
    mutating func updateEnrollment(_ updated: ConsoleEnrollment) -> Bool {
        enrollment = updated
        guard hasActiveSession else { return false }
        return enrollment.shouldRelink(sessionHostId: activeSessionHostId)
    }

    /// Record a newly saved or restored session and return `true` when it already disagrees with
    /// the current enrollment (for example, when enrollment arrived while the passkey sheet was open).
    mutating func didSaveSession(hostId: String?) -> Bool {
        hasActiveSession = true
        activeSessionHostId = hostId
        return enrollment.shouldRelink(sessionHostId: hostId)
    }

    /// Clear the active session linkage after sign-out or relink teardown.
    mutating func didClearSession() {
        hasActiveSession = false
        activeSessionHostId = nil
    }
}

/// What a Keychain read of the saved Console sign-in means for the screen (#804).
///
/// A fresh install has nothing saved, which is the normal first-run screen and
/// never an error. A build without a Keychain access group (an unsigned
/// Simulator build has no `application-identifier` entitlement) cannot have
/// saved anything either: the system answers "missing entitlement" instead of
/// "not found", and that is the same first run. Only a real failure to read an
/// item that may exist, such as a locked device, is shown.
enum SavedSignInRead: Equatable {
    /// Nothing is saved, or nothing could ever have been saved by this build.
    case nothingSaved
    /// The read failed; a saved sign-in may exist but could not be read.
    case failed

    /// `errSecItemNotFound`: no item matches.
    static let itemNotFound: Int32 = -25300
    /// `errSecMissingEntitlement`: this build has no Keychain access group.
    static let missingEntitlement: Int32 = -34018

    /// Sorts a failed `SecItemCopyMatching` status; success is handled by the caller.
    init(status: Int32) {
        self = status == Self.itemNotFound || status == Self.missingEntitlement ? .nothingSaved : .failed
    }

    /// The words for a sign-in that could not be saved, so the person knows
    /// whether trying again can help.
    static func saveFailure(status: Int32) -> String {
        status == missingEntitlement
            ? "This build can’t keep a sign-in (unsigned build). A signed build can."
            : "Couldn’t save your sign-in in Keychain."
    }
}
