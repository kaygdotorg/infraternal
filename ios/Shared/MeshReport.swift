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

    /// The admitted coordinator name, when the snapshot includes it.
    var name: String?
    /// The peer's mesh node id, matched against the server's presence list (#726). Absent
    /// in reports from tunnels built before it.
    var node: UInt64?

    /// A quiet session still renews within three minutes on a working path.
    static let freshHandshakeSeconds: UInt64 = 180

    /// The machine name, or its mesh address when no name was published.
    var label: String { name.flatMap { $0.isEmpty ? nil : $0 } ?? address }

    /// How the tunnel names a linked relay path (`RELAY_PREFIX` in the tunnel's mobile_mesh.rs).
    static let relayPrefix = "Relay via "
    /// How the tunnel names a relay path that waits for the peer to join (`WAITING_PREFIX`).
    static let waitingPrefix = "Waiting for relay via "

    /// Show a path only after the peer answered a handshake on this tunnel. A relayed peer
    /// whose other end has not joined yet waits; that is no path either, but it is not idle.
    var path: PeerPathState {
        if let endpoint, endpoint.hasPrefix(Self.waitingPrefix) { return .waiting }
        guard let endpoint, let age = handshakeAgeSeconds, age <= Self.freshHandshakeSeconds else {
            return .noPath
        }
        return endpoint.hasPrefix(Self.relayPrefix) ? .relay : .direct
    }

    /// The row's state once the server's presence list is known: a peer with no working
    /// path whose host the server sees offline is Offline, which explains the missing path
    /// better than "No path" or "Waiting". A working path always wins: traffic this phone
    /// sees is first-hand, and the server's view can lag it by a poll.
    func state(presence: [UInt64: Bool]) -> PeerPathState {
        let own = path
        guard !own.reachable, let node, presence[node] == false else { return own }
        return .offline
    }

    /// Pull the relay host out of a linked or waiting relay label.
    var relay: String? {
        guard let endpoint else { return nil }
        for prefix in [Self.relayPrefix, Self.waitingPrefix] where endpoint.hasPrefix(prefix) {
            return String(endpoint.dropFirst(prefix.count))
        }
        return nil
    }

    /// Keep the handshake age and its unit together in the details view.
    var handshakeLabel: String {
        handshakeAgeSeconds.map { "\($0)\u{00a0}s\u{00a0}ago" } ?? "Never"
    }

    /// Bytes this phone sent to the peer.
    var sentLabel: String { Self.byteLabel(sentBytes) }

    /// Bytes this phone received from the peer.
    var receivedLabel: String { Self.byteLabel(receivedBytes) }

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
    /// The enrolled device UUID kept by the extension, when joined (D427).
    let hostId: String?

    /// Creates a report with optional enrolled device identifier.
    init(keepsJoin: Bool, signedIn: Bool, peers: [PeerLine]?, hostId: String? = nil) {
        self.keepsJoin = keepsJoin
        self.signedIn = signedIn
        self.peers = peers
        self.hostId = hostId
    }

    /// The status row's title once the extension reports. It says whose connection it is,
    /// like every status word (#726, TASTE "Status never says a bare VPN on"): this
    /// iPhone counts as in its mesh once the server has signed it in, because the server
    /// hands out the peers. The peer summary below stays a separate fact, so a peer list
    /// without a sign-in still reads "Connecting".
    var headline: String { signedIn ? "Connected to your mesh" : "Connecting to your mesh" }
}

/// States that fit on a single peer row.
enum PeerPathState: String, Equatable {
    case direct = "Direct"
    case relay = "Relay"
    /// Relayed by this phone, still waiting for the peer to join (#837).
    case waiting = "Waiting"
    /// The server sees the peer's host offline: asleep, off or away from a network (#726).
    case offline = "Offline"
    case noPath = "No path"

    /// Whether packets reach the peer now.
    var reachable: Bool { self == .direct || self == .relay }
}

/// Partitions the current report and filters both groups without changing the total.
struct MeshPeerGroups {
    /// Matching peers with a recent handshake.
    private(set) var reachable: [PeerLine] = []
    /// Matching peers without a proven path: offline, waiting, or no path.
    private(set) var unreachable: [PeerLine] = []
    /// The summary of all peers, even while the filter is on.
    let summary: String

    /// Keep the coordinator order within each group and match the name or address.
    /// `presence` only changes a row's words, never its group: an offline peer had no
    /// path either.
    init(peers: [PeerLine], query: String) {
        let query = query.trimmingCharacters(in: .whitespacesAndNewlines)
        var reachableCount = 0
        for peer in peers {
            let online = peer.path.reachable
            if online { reachableCount += 1 }
            guard query.isEmpty || peer.label.localizedStandardContains(query)
                    || peer.address.localizedStandardContains(query) else { continue }
            if online { reachable.append(peer) }
            else { unreachable.append(peer) }
        }
        summary = "\(reachableCount) of \(peers.count) reachable"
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
