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
            "The phone could not erase its key. Nothing was removed. Try again."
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
