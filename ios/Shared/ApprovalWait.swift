/// Waits for the owner to approve a device join (#580).
///
/// The person may leave the app while it waits, to send the approval link to a
/// device that holds their passkey. A poll that the network cuts off during that
/// time is not a refusal, so the wait goes on until the request itself expires.

import Foundation

/// Polls one approval until it is granted, refused or expired.
enum ApprovalWait {
    /// What one poll answered.
    enum Poll<Value> {
        /// Not approved yet: ask again after this pause.
        case pending(Duration)
        /// Approved.
        case approved(Value)
    }

    /// The pause after a poll that did not reach the server.
    static let pauseAfterLostPoll: Duration = .seconds(2)

    /// Whether a failed poll says only that the network did not carry it. A
    /// cancelled request is the app stopping, and every other failure, such as a
    /// certificate the system refuses, ends the wait.
    static func isLostPoll(_ error: Error) -> Bool {
        guard let error = error as? URLError else { return false }
        switch error.code {
        case .timedOut, .networkConnectionLost, .notConnectedToInternet, .cannotConnectToHost,
             .cannotFindHost, .dnsLookupFailed, .dataNotAllowed, .internationalRoamingOff,
             .callIsActive, .backgroundSessionWasDisconnected:
            return true
        default:
            return false
        }
    }

    /// Asks until `poll` reports the approval. Returns nil once `deadline` has
    /// passed, and throws what `poll` or `pause` throw, apart from a lost poll.
    static func run<Value, Waiting: Clock>(
        until deadline: Waiting.Instant,
        clock: Waiting,
        pause: (Duration) async throws -> Void,
        poll: () async throws -> Poll<Value>
    ) async throws -> Value? where Waiting.Duration == Duration {
        while clock.now < deadline {
            let wait: Duration
            do {
                switch try await poll() {
                case let .approved(value): return value
                case let .pending(duration): wait = duration
                }
            } catch let error where isLostPoll(error) {
                wait = pauseAfterLostPoll
            }
            try await pause(wait)
        }
        return nil
    }
}
