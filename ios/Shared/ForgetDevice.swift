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
    /// Asks the running extension to forget its join: with `everywhere`, the
    /// server retires this device first. Nil when the extension did not answer.
    func erase(everywhere: Bool) async -> ForgetMessage.Reply?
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
///
/// By default the server retires this device first, with a request only this
/// phone's key can sign (#726). If it cannot, nothing is erased and the person is
/// told what stays on the server; they may then forget this iPhone here only.
enum ForgetDevice {
    /// The phone still holds the join.
    struct NotErased: Error, CustomStringConvertible {
        /// What to do next.
        var description: String {
            "This iPhone couldn’t confirm the removal. Try again."
        }
    }

    /// The server did not retire this iPhone, so the phone kept its join.
    struct NotRetired: Error, CustomStringConvertible {
        /// What the server did.
        let server: ServerRetirement
        /// What happened, in the person's words.
        var description: String { server.problem ?? NotErased().description }
    }

    /// The pause between two looks at the tunnel.
    static let interval: Duration = .milliseconds(100)

    /// Erases the join and removes the profile, or throws and keeps both. With
    /// `everywhere`, the server must retire this device before anything is erased.
    /// Returns what the server did.
    @MainActor
    @discardableResult
    static func run(
        _ tunnel: some ForgettableTunnel,
        everywhere: Bool = true,
        pause: (Duration) async throws -> Void
    ) async throws -> ServerRetirement {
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
        guard running, let reply = await tunnel.erase(everywhere: everywhere) else {
            tunnel.stop()
            throw NotErased()
        }
        guard reply.erased else {
            tunnel.stop()
            if !reply.server.allowsErase { throw NotRetired(server: reply.server) }
            throw NotErased()
        }
        try await stop(tunnel, pause: pause)
        try await tunnel.removeProfile()
        return reply.server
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
