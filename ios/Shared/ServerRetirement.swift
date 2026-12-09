/// What the server did when this iPhone was forgotten (#726).
///
/// Forget asks the server to retire this device before it erases anything from the
/// phone, so starting over never leaves the old iPhone listed. The request is signed
/// by the device's own key, which only this phone holds. The app and the extension
/// both use these types: the extension sends the request and the app shows the result.

import Foundation

/// The server's part of a Forget.
enum ServerRetirement: String, Codable, Equatable, Sendable {
    /// The server no longer lists this iPhone.
    case retired
    /// The server does not know this iPhone and its key: it was removed and
    /// forgotten there already, or this join belongs to a server that was reset.
    case unknown
    /// No answer, or one that says nothing about this iPhone.
    case unreachable
    /// This phone kept no join, so the server has nothing of it to retire.
    case nothingSaved
    /// A join is saved but cannot be read or signed.
    case unreadable
    /// The person chose to forget this iPhone here only.
    case skipped

    /// The outcome for the HTTP status the server answered with, or nil when no
    /// answer came. `204` means retired (also when asked again later), `403` that
    /// the server refused this device and key.
    static func of(status: Int?) -> ServerRetirement {
        switch status {
        case 204: .retired
        case 403: .unknown
        default: .unreachable
        }
    }

    /// Whether the phone may now erase its key. Erasing after a failed request
    /// would leave a device on the server that nothing can retire any more, so
    /// only an explicit choice to forget here alone may do that.
    var allowsErase: Bool {
        switch self {
        case .retired, .nothingSaved, .skipped: true
        case .unknown, .unreachable, .unreadable: false
        }
    }

    /// What the person reads after an erase this outcome allowed, or nil when it
    /// allows none. Only `retired` may say the server removed this iPhone:
    /// `nothingSaved` and `skipped` never reached the server.
    var doneDetail: String? {
        switch self {
        case .retired:
            "This iPhone is removed from the server and its key is erased."
        case .nothingSaved:
            "This iPhone had no saved join, so nothing was removed from the server. Its VPN setup is cleared here."
        case .skipped:
            "This iPhone's key is erased. Remove it on the web to end its access."
        case .unknown, .unreachable, .unreadable:
            nil
        }
    }

    /// What the person reads when the server part did not happen, or nil.
    var problem: String? {
        switch self {
        case .retired, .nothingSaved, .skipped:
            nil
        case .unknown:
            "The server does not recognise this iPhone, so nothing was removed there."
        case .unreachable:
            "The server could not be reached, so this iPhone is still listed there."
        case .unreadable:
            "This iPhone's key could not be read, so it could not remove itself from the server."
        }
    }
}

/// The app's request to the extension, and what it answers.
enum ForgetMessage {
    /// The provider command that retires on the server first, then erases.
    static let everywhere = "forget"
    /// The provider command that erases this phone's join only.
    static let hereOnly = "forget-here"

    /// The extension's answer.
    struct Reply: Codable, Equatable, Sendable {
        /// Whether the phone's key and mesh files are gone.
        var erased: Bool
        /// What the server did.
        var server: ServerRetirement
    }
}
