/// What the extension says about its server link and its mesh, and the honest
/// words for it (#580).

import Foundation

/// One peer as the mesh engine sees it.
struct PeerLine: Codable, Equatable {
    /// The peer's mesh address.
    let address: String
    /// Where packets are sent; nil while this phone waits to hear from the peer.
    let endpoint: String?
    /// Seconds since the last handshake; nil before the first one.
    let handshakeAgeSeconds: UInt64?
    /// Bytes received from the peer.
    let receivedBytes: UInt64
    /// Bytes sent to the peer.
    let sentBytes: UInt64

    /// A handshake this recent means packets get through now. The protocol renews
    /// a working session's handshake within about two minutes and gives up on one
    /// after three.
    static let freshHandshakeSeconds: UInt64 = 180

    /// Whether this peer answered recently.
    var answers: Bool {
        handshakeAgeSeconds.map { $0 <= Self.freshHandshakeSeconds } ?? false
    }

    /// Name the active path separately so a network move is easy to spot.
    var pathLabel: String {
        guard let endpoint else { return "No path yet" }
        return endpoint.hasPrefix("Relay via ") ? endpoint : "Direct"
    }

    /// Keep each fact together and let the lines wrap at the separators.
    var trafficSummary: String {
        let gap = "\u{00a0}"
        let heard = handshakeAgeSeconds.map { "handshake\(gap)\($0)\(gap)s\(gap)ago" }
            ?? "no\(gap)handshake\(gap)yet"
        return "\(heard) · sent\(gap)\(Self.byteLabel(sentBytes)) · received\(gap)\(Self.byteLabel(receivedBytes))"
    }

    /// Use binary units and keep the unit attached to its number.
    private static func byteLabel(_ bytes: UInt64) -> String {
        if bytes < 1_024 { return "\(bytes)\u{00a0}B" }
        let mib = bytes >= 1_048_576
        let value = Double(bytes) / (mib ? 1_048_576 : 1_024)
        let number = String(format: "%.1f", locale: Locale(identifier: "en_US_POSIX"), value)
        return "\(number)\u{00a0}\(mib ? "MiB" : "KiB")"
    }
}

/// The extension's answer to a "report" message.
struct MeshReport: Codable, Equatable {
    /// What the extension answers when asked to join while it keeps a join.
    static let alreadyJoined = "already-joined"

    /// Whether the extension holds a join the server accepted.
    let keepsJoin: Bool
    /// Whether the server link is up and signed in.
    let signedIn: Bool
    /// The peers, or nil while the engine is busy and cannot say.
    let peers: [PeerLine]?

    /// The state in a few words. Only a recent handshake counts as connected: a
    /// server link alone moves no mesh packet.
    var headline: String {
        guard signedIn else { return "Connecting to the server" }
        let answering = peers?.filter(\.answers).count ?? 0
        guard answering > 0 else { return "Signed in · no peer path yet" }
        return "Connected · \(answering) of \(peers?.count ?? answering) peers"
    }

    /// What the headline means.
    var explanation: String {
        if !signedIn { return "The VPN is on. It reaches the server again as soon as the network allows." }
        if (peers?.contains(where: \.answers)) ?? false { return "Mesh packets reach these peers." }
        return "The server accepted this device. No other device has answered yet."
    }
}

#if INFRATERNAL_RELAY_DIAGNOSTICS
/// An on-demand reading from the packet tunnel's own process.
struct ExtensionDiagnostics: Codable, Equatable {
    /// Scopes counter comparisons to one provider instance. Never copied to the report.
    let instance: UUID
    /// Monotonic nanoseconds, including time when the phone is asleep.
    let clockNanoseconds: UInt64
    /// The memory the system currently charges to the extension.
    let footprint: UInt64?
    /// The kernel's highest physical footprint for this process.
    let peakFootprint: UInt64?
    /// The kernel's cumulative interrupt wakeups for the process.
    let interruptWakeups: UInt64?
    /// The kernel's cumulative platform-idle wakeups for the process.
    let platformIdleWakeups: UInt64?

    /// Report the wakeups between two readings. A new provider invalidates the interval.
    func idleSample(since start: Self) -> ExtensionIdleSample? {
        guard instance == start.instance, clockNanoseconds >= start.clockNanoseconds else {
            return nil
        }
        return ExtensionIdleSample(
            seconds: (clockNanoseconds - start.clockNanoseconds) / 1_000_000_000,
            interruptWakeups: Self.increase(from: start.interruptWakeups, to: interruptWakeups),
            platformIdleWakeups: Self.increase(from: start.platformIdleWakeups, to: platformIdleWakeups)
        )
    }

    /// Leave missing or reset kernel counters out of the result.
    private static func increase(from first: UInt64?, to last: UInt64?) -> UInt64? {
        guard let first, let last, last >= first else { return nil }
        return last - first
    }

    /// A short memory value for the on-screen rows and the copyable text.
    static func memoryLabel(_ bytes: UInt64?) -> String {
        guard let bytes else { return "Unavailable" }
        return String(format: "%.2f MiB", locale: Locale(identifier: "en_US_POSIX"), Double(bytes) / 1_048_576)
    }

    /// Copy only counters, units and the sample window.
    func copyableReport(idle: ExtensionIdleSample?) -> String {
        var lines = [
            "Infraternal VPN diagnostics",
            "Current memory: \(Self.memoryLabel(footprint))",
            "Peak memory: \(Self.memoryLabel(peakFootprint))",
        ]
        if let idle {
            lines.append("Idle sample: \(idle.seconds) s")
            lines.append("Interrupt wakeups: \(ExtensionIdleSample.countLabel(idle.interruptWakeups))")
            lines.append("Platform idle wakeups: \(ExtensionIdleSample.countLabel(idle.platformIdleWakeups))")
        }
        return lines.joined(separator: "\n")
    }
}

/// The wakeups observed while the tester leaves the VPN alone.
struct ExtensionIdleSample: Equatable {
    /// Whole seconds in the observation window, including sleep.
    let seconds: UInt64
    /// Interrupt wakeups observed during that window.
    let interruptWakeups: UInt64?
    /// Platform-idle wakeups observed during that window.
    let platformIdleWakeups: UInt64?

    /// Keep an unavailable counter distinct from zero observed wakeups.
    static func countLabel(_ count: UInt64?) -> String {
        count.map(String.init) ?? "Unavailable"
    }
}
#endif
