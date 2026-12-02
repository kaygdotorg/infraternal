/// Erases a kept join from this phone, whatever the VPN is doing (#580).

import Foundation

/// The VPN actions forgetting needs. The app takes them from the system, and the
/// tests stand in for them.
@MainActor
protocol ForgettableTunnel {
    /// What the system says about the tunnel now.
    var status: TunnelStart.Status { get }
    /// Asks the tunnel to stop.
    func stop()
    /// Starts the tunnel only to erase: the extension resumes nothing.
    func startToForget() async throws
    /// Asks the running extension to erase its join; true once it has.
    func erase() async -> Bool
    /// Removes the VPN profile.
    func removeProfile() async throws
}

/// Forgetting a device.
///
/// Only the extension can reach its keychain item and its mesh directory, so it
/// must run to erase them. The tunnel is stopped first, which releases the mesh
/// node, then started for this one purpose. The profile goes only after the
/// extension confirms the erase: removing it earlier would leave the key behind
/// with nothing left to say so.
enum ForgetDevice {
    /// The phone still holds the join.
    struct NotErased: Error, CustomStringConvertible {
        /// What to do next.
        var description: String {
            "The VPN could not confirm removal. Try again."
        }
    }

    /// The pause between two looks at the tunnel.
    static let interval: Duration = .milliseconds(100)

    /// Erases the join and removes the profile, or throws and keeps both.
    @MainActor
    static func run(
        _ tunnel: some ForgettableTunnel,
        pause: (Duration) async throws -> Void
    ) async throws {
        try await stop(tunnel, pause: pause)
        try await tunnel.startToForget()
        var start = TunnelStart()
        var running = false
        for _ in 0..<600 where !running {
            switch start.observe(tunnel.status) {
            case .up: running = true
            case .failed: throw NotErased()
            case .waiting: try await pause(interval)
            }
        }
        guard running, await tunnel.erase() else {
            tunnel.stop()
            throw NotErased()
        }
        try await stop(tunnel, pause: pause)
        try await tunnel.removeProfile()
    }

    /// Stops the tunnel and waits until the system reports it stopped.
    @MainActor
    private static func stop(
        _ tunnel: some ForgettableTunnel,
        pause: (Duration) async throws -> Void
    ) async throws {
        tunnel.stop()
        for _ in 0..<150 {
            if tunnel.status == .disconnected || tunnel.status == .invalid { return }
            try await pause(interval)
        }
        throw NotErased()
    }
}

/// Waits for one extension reply. The system may lose the callback when the
/// extension exits, or deliver it after the app has cancelled the request.
enum ProviderReplyWait {
    /// The extension did not answer before the caller's deadline.
    struct NoReply: Error {}

    /// Starts a callback-based request and returns its first reply. A deadline
    /// or cancellation releases the waiter even if the system keeps the callback.
    @MainActor
    static func receive(
        timeout: Duration? = nil,
        start: (@escaping @Sendable (Result<Data, Error>) -> Void) throws -> Void
    ) async throws -> Data {
        try Task.checkCancellation()
        let (replies, reply) = AsyncThrowingStream<Data, Error>.makeStream(bufferingPolicy: .bufferingOldest(1))
        var deadline: Task<Void, Never>?
        if let timeout {
            deadline = Task {
                do {
                    try await Task.sleep(for: timeout)
                    reply.finish(throwing: NoReply())
                } catch {
                    // The reply arrived before its deadline.
                }
            }
        }
        defer {
            deadline?.cancel()
            reply.finish()
        }
        try start { result in
            reply.yield(with: result)
            reply.finish()
        }
        var iterator = replies.makeAsyncIterator()
        let bytes = try await iterator.next()
        try Task.checkCancellation()
        guard let bytes else { throw NoReply() }
        return bytes
    }
}
